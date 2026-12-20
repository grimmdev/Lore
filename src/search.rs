use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};

use crate::crypto::{
    decrypt_lore_bytes, is_encrypted_envelope, split_and_verify_signature, DecryptCredentials,
};
use crate::format::{
    decode_numbered_lines, decode_postings, ChunkKind, CitationPolicy, PackHeader, PackIndex,
    PackManifest, SourceRef, FIELD_BODY, FIELD_EXACT, FIELD_PATH, FIELD_SCOPE, HEADER_SIZE,
};
use crate::tokenize::{
    concept_lookup, extract_index_terms, is_test_file_path, parse_query_concepts,
    snap_typo_to_glossary, stem_word, QueryConcept,
};

const CLUSTER_CACHE_CAPACITY: usize = 16;

const FRAMING_STEMS: &[&str] = &[
    "account", "adapter", "add", "admin", "administrat", "algorithm", "allow", "appear", "applic",
    "apply", "ask", "avail", "base", "belong", "build", "built", "call", "chang", "check", "choos",
    "chosen", "client", "codebas", "column", "come", "common", "complet", "compon", "component",
    "confirm", "connect", "contain", "control", "creat", "current", "custom", "databas", "defin",
    "deliver", "describ", "determin", "differ", "direct", "display", "driver", "enabl", "engin",
    "enter", "expect", "explain", "extra", "feat", "featur", "field", "file", "find", "first",
    "follow", "found", "foundat", "framework", "full", "generat", "handl", "handler", "happen",
    "help", "hold", "identif", "implement", "includ", "info", "inform", "instal", "instead",
    "integrat", "item", "keep", "kept", "left", "leav", "librar", "librari", "line", "link",
    "list", "load", "local", "locat", "look", "main", "manag", "mark", "match", "mean", "mechan",
    "mechanism", "mention", "method", "miss", "mode", "modul", "multipl", "normal", "number",
    "offer", "open", "oper", "order", "origin", "output", "packag", "page", "paramet", "parameter",
    "part", "pass", "perform", "place", "platform", "plugin", "point", "possibl", "present",
    "prevent", "primar", "process", "produc", "project", "properti", "property", "protocol",
    "provid", "public", "purpos", "read", "recogn", "recogniz", "refer", "regist", "relat",
    "releas", "remov", "replac", "repo", "repositori", "report", "repres", "represent", "request",
    "requir", "result", "return", "run", "section", "select", "send", "sent", "separ", "serv",
    "server", "servic", "set", "side", "singl", "site", "softwar", "source", "speci", "special",
    "specif", "specifi", "stabl", "standard", "start", "state", "step", "store", "strateg",
    "strategi", "string", "structur", "style", "suppli", "supply", "support", "switch", "system",
    "tabl", "target", "text", "time", "toggl", "tool", "toolkit", "total", "trigger", "turn",
    "type", "unit", "updat", "user", "valu", "view", "visibl", "wait", "write", "written",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub pack_slug: String,
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub kind: String,
    pub scope: String,
    pub text: String,
    pub score: f32,
    pub citation: String,
    pub url: Option<String>,
}

impl SearchHit {
    pub fn to_source_ref(&self) -> SourceRef {
        SourceRef {
            path: self.path.clone(),
            start_line: self.start_line,
            end_line: self.end_line,
            url: self.url.clone(),
        }
    }
}

enum PackStorage {
    Disk(PathBuf),
    Memory(Arc<Vec<u8>>),
}

pub struct LorePack {
    pub path: PathBuf,
    pub file_size: u64,
    pub encrypted: bool,
    pub signed: bool,
    pub signature_verified: Option<bool>,
    pub header: PackHeader,
    pub index: PackIndex,
    storage: PackStorage,
    subject_stems: HashSet<String>,
    cluster_cache: Mutex<VecDeque<(u32, Arc<Vec<u8>>)>>,
}

impl LorePack {
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::open_with_credentials(path, &DecryptCredentials::default())
    }

    pub fn open_with_credentials(path: &Path, creds: &DecryptCredentials) -> Result<Self, String> {
        let mut f = File::open(path)
            .map_err(|e| format!("Cannot open .lore pack '{}': {}", path.display(), e))?;
        let file_size = f
            .metadata()
            .map_err(|e| format!("Cannot stat '{}': {}", path.display(), e))?
            .len();
        if file_size < 4 {
            return Err(format!(
                "File '{}' is too small to be a valid .lore pack",
                path.display()
            ));
        }

        // Fast check: if verification is requested or if a signature trailer may be present, inspect tail
        let mut raw_bytes_opt: Option<Vec<u8>> = None;
        let need_full_read = creds.verify_key.is_some() || creds.require_signed;
        let mut signed = false;
        let mut signature_verified = None;

        if need_full_read || file_size <= 8 * 1024 * 1024 {
            let mut all = Vec::with_capacity(file_size as usize);
            f.read_to_end(&mut all)
                .map_err(|e| format!("Failed reading .lore pack: {}", e))?;
            let (payload_slice, is_sig, sig_ok) = split_and_verify_signature(
                &all,
                creds.verify_key.as_ref(),
                creds.require_signed,
            )?;
            signed = is_sig;
            signature_verified = sig_ok;
            if is_sig || is_encrypted_envelope(payload_slice) {
                raw_bytes_opt = Some(payload_slice.to_vec());
            } else {
                drop(all);
                f.seek(SeekFrom::Start(0))
                    .map_err(|e| format!("Seek failed: {}", e))?;
            }
        }

        let (encrypted, storage, hdr_buf, comp_idx) = if let Some(payload) = raw_bytes_opt {
            if is_encrypted_envelope(&payload) {
                let decrypted = decrypt_lore_bytes(&payload, creds)?;
                if decrypted.len() < HEADER_SIZE {
                    return Err("Decrypted .lore payload is too small".to_string());
                }
                let mut hdr_buf = [0u8; HEADER_SIZE];
                hdr_buf.copy_from_slice(&decrypted[0..HEADER_SIZE]);
                let header = PackHeader::decode(&hdr_buf)?;
                if header.index_offset + header.index_len > decrypted.len() as u64 {
                    return Err("Corrupted .lore pack: index section exceeds payload bounds".to_string());
                }
                let idx_start = header.index_offset as usize;
                let idx_end = idx_start + (header.index_len as usize);
                let comp_idx = decrypted[idx_start..idx_end].to_vec();
                (true, PackStorage::Memory(Arc::new(decrypted)), hdr_buf, comp_idx)
            } else {
                if payload.len() < HEADER_SIZE {
                    return Err("Signed .lore payload is too small".to_string());
                }
                let mut hdr_buf = [0u8; HEADER_SIZE];
                hdr_buf.copy_from_slice(&payload[0..HEADER_SIZE]);
                let header = PackHeader::decode(&hdr_buf)?;
                if header.index_offset + header.index_len > payload.len() as u64 {
                    return Err("Corrupted .lore pack: index section exceeds payload bounds".to_string());
                }
                let idx_start = header.index_offset as usize;
                let idx_end = idx_start + (header.index_len as usize);
                let comp_idx = payload[idx_start..idx_end].to_vec();
                (false, PackStorage::Memory(Arc::new(payload)), hdr_buf, comp_idx)
            }
        } else {
            if file_size < HEADER_SIZE as u64 {
                return Err(format!(
                    "File '{}' is too small to be a valid .lore pack",
                    path.display()
                ));
            }
            let mut hdr_buf = [0u8; HEADER_SIZE];
            f.read_exact(&mut hdr_buf)
                .map_err(|e| format!("Failed reading .lore header: {}", e))?;
            let header = PackHeader::decode(&hdr_buf)?;
            if header.index_offset + header.index_len > file_size {
                return Err("Corrupted .lore pack: index section exceeds file bounds".to_string());
            }
            f.seek(SeekFrom::Start(header.index_offset))
                .map_err(|e| format!("Seek to index failed: {}", e))?;
            let mut comp_idx = vec![0u8; header.index_len as usize];
            f.read_exact(&mut comp_idx)
                .map_err(|e| format!("Failed reading compressed index: {}", e))?;
            (false, PackStorage::Disk(path.to_path_buf()), hdr_buf, comp_idx)
        };

        let header = PackHeader::decode(&hdr_buf)?;
        let raw_idx = inflate_bytes(&comp_idx)?;
        let index: PackIndex = PackIndex::from_binary_blob(&raw_idx)?;

        let mut subject_stems = HashSet::new();
        for t in extract_index_terms(&format!("{} {}", index.manifest.slug, index.manifest.title)) {
            subject_stems.insert(t.term);
        }

        Ok(Self {
            path: path.to_path_buf(),
            file_size,
            encrypted,
            signed,
            signature_verified,
            header,
            index,
            storage,
            subject_stems,
            cluster_cache: Mutex::new(VecDeque::with_capacity(CLUSTER_CACHE_CAPACITY)),
        })
    }

    pub fn manifest(&self) -> &PackManifest {
        &self.index.manifest
    }

    pub fn is_refused_by_policy(&self, question: &str) -> bool {
        let lower = question.to_ascii_lowercase();
        self.index
            .manifest
            .steering
            .refuse_topics
            .iter()
            .any(|topic| !topic.trim().is_empty() && lower.contains(&topic.to_ascii_lowercase()))
    }

    pub fn format_citation(
        &self,
        stored_path: &str,
        scope: &str,
        start_line: u32,
        end_line: u32,
        url: Option<&str>,
    ) -> String {
        match self.index.manifest.citation_policy {
            CitationPolicy::None => String::new(),
            CitationPolicy::Logical => {
                if scope.is_empty() || stored_path.contains(scope) {
                    stored_path.to_string()
                } else {
                    format!("{} :: {}", stored_path, scope)
                }
            }
            CitationPolicy::Module => {
                let stem = stored_path
                    .rsplit('/')
                    .next()
                    .unwrap_or(stored_path)
                    .split('.')
                    .next()
                    .unwrap_or(stored_path);
                if scope.is_empty() {
                    stem.to_string()
                } else {
                    format!("{} :: {}", stem, scope)
                }
            }
            CitationPolicy::FileOnly => stored_path.to_string(),
            CitationPolicy::Exact => {
                let span = if start_line == 0 {
                    stored_path.to_string()
                } else if start_line == end_line {
                    format!("{}:{}", stored_path, start_line)
                } else {
                    format!("{}:{}-{}", stored_path, start_line, end_line)
                };
                if let Some(u) = url {
                    format!("[{}]({})", span, u)
                } else {
                    span
                }
            }
        }
    }

    pub fn build_source_url(&self, rel_path: &str, start_line: u32, end_line: u32) -> Option<String> {
        if self.index.manifest.citation_policy != CitationPolicy::Exact || start_line == 0 {
            return None;
        }
        let base = self.index.manifest.repo_url.as_deref()?.trim_end_matches('/');
        let sha = self.index.manifest.source_ref.as_deref()?;
        if sha.is_empty() {
            return None;
        }
        let encoded_path = rel_path
            .split('/')
            .map(percent_encode_segment)
            .collect::<Vec<_>>()
            .join("/");
        if start_line == end_line {
            Some(format!(
                "{}/blob/{}/{}#L{}",
                base, sha, encoded_path, start_line
            ))
        } else {
            Some(format!(
                "{}/blob/{}/{}#L{}-L{}",
                base, sha, encoded_path, start_line, end_line
            ))
        }
    }

    pub fn match_verified_fact(&self, question: &str) -> Option<(String, Vec<SourceRef>)> {
        if self.is_refused_by_policy(question) || self.index.manifest.facts.is_empty() {
            return None;
        }
        let normalized_q = self.apply_glossary_typo_snap_to_text(question);
        let lower_q = normalized_q.to_ascii_lowercase();
        let mut best: Option<(usize, usize, &str, &[SourceRef])> = None;
        for (idx, fact) in self.index.manifest.facts.iter().enumerate() {
            let matched = fact.match_all.iter().all(|group| {
                group
                    .iter()
                    .any(|alt| lower_q.contains(&alt.to_ascii_lowercase()))
            });
            if matched {
                let specificity = fact.match_all.len();
                let should_take = match best {
                    None => true,
                    Some((best_spec, _, _, _)) => specificity > best_spec,
                };
                if should_take {
                    best = Some((specificity, idx, &fact.answer, &fact.sources));
                }
            }
        }
        let (_, _, answer, sources) = best?;
        let enriched = sources
            .iter()
            .map(|s| SourceRef {
                path: s.path.clone(),
                start_line: s.start_line,
                end_line: s.end_line,
                url: self.build_source_url(&s.path, s.start_line, s.end_line),
            })
            .collect();
        Some((answer.to_string(), enriched))
    }

    pub fn read_chunk_raw(&self, chunk_id: u32) -> Result<String, String> {
        let meta = self
            .index
            .chunks
            .get(chunk_id as usize)
            .ok_or_else(|| "Invalid chunk ID".to_string())?;
        let cluster = self.load_cluster(meta.cluster_id)?;
        let start = meta.cluster_offset as usize;
        let end = start + (meta.byte_len as usize);
        if end > cluster.len() {
            return Err("Corrupted cluster slice bounds".to_string());
        }
        Ok(String::from_utf8_lossy(&cluster[start..end]).into_owned())
    }

    fn load_cluster(&self, cluster_id: u32) -> Result<Arc<Vec<u8>>, String> {
        {
            let mut cache = self.cluster_cache.lock().unwrap();
            if let Some(pos) = cache.iter().position(|(id, _)| *id == cluster_id) {
                let entry = cache.remove(pos).unwrap();
                let data = Arc::clone(&entry.1);
                cache.push_back(entry);
                return Ok(data);
            }
        }
        let cmeta = self
            .index
            .clusters
            .get(cluster_id as usize)
            .ok_or_else(|| format!("Invalid cluster ID {}", cluster_id))?;
        let raw = match &self.storage {
            PackStorage::Disk(disk_path) => {
                let mut f = File::open(disk_path)
                    .map_err(|e| format!("Failed opening pack '{}': {}", disk_path.display(), e))?;
                f.seek(SeekFrom::Start(cmeta.offset))
                    .map_err(|e| format!("Cluster seek failed: {}", e))?;
                let mut comp = vec![0u8; cmeta.compressed_len as usize];
                f.read_exact(&mut comp)
                    .map_err(|e| format!("Cluster read failed: {}", e))?;
                Arc::new(inflate_bytes(&comp)?)
            }
            PackStorage::Memory(mem_bytes) => {
                let start = cmeta.offset as usize;
                let end = start + (cmeta.compressed_len as usize);
                if end > mem_bytes.len() {
                    return Err("Corrupted in-memory cluster bounds".to_string());
                }
                Arc::new(inflate_bytes(&mem_bytes[start..end])?)
            }
        };

        let mut cache = self.cluster_cache.lock().unwrap();
        if cache.len() >= CLUSTER_CACHE_CAPACITY {
            cache.pop_front();
        }
        cache.push_back((cluster_id, Arc::clone(&raw)));
        Ok(raw)
    }

    fn lookup_term(&self, term: &str) -> Option<&crate::format::TermEntry> {
        self.index
            .terms
            .binary_search_by(|e| e.term.as_str().cmp(term))
            .ok()
            .map(|idx| &self.index.terms[idx])
    }

    pub fn mentions_pack(&self, question: &str) -> bool {
        let q_terms = extract_index_terms(question);
        q_terms.iter().any(|t| self.subject_stems.contains(&t.term))
    }

    /// Rewrites misspelled words in a question when they confidently snap to this pack's glossary.
    pub fn apply_glossary_typo_snap_to_text(&self, question: &str) -> String {
        if self.index.manifest.glossary.is_empty() {
            return question.to_string();
        }
        let mut words = Vec::new();
        for raw_word in question.split_whitespace() {
            let clean: String = raw_word
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect::<String>()
                .to_ascii_lowercase();
            if clean.len() >= 5
                && self.lookup_term(&clean).is_none()
                && self.lookup_term(&stem_word(&clean)).is_none()
            {
                if let Some(snapped) = snap_typo_to_glossary(&clean, &self.index.manifest.glossary) {
                    words.push(snapped.to_string());
                    continue;
                }
            }
            words.push(raw_word.to_string());
        }
        words.join(" ")
    }

    /// Safe multi-turn follow-up subject carryover: extracts up to 2 high-specificity pack entities
    /// from the prior turn when the current question uses follow-up pronouns (`it`, `those`, `that`, `them`).
    pub fn augment_with_prior_context(&self, question: &str, prior_turn: Option<&str>) -> String {
        let Some(prev) = prior_turn else {
            return question.to_string();
        };
        if prev.trim().is_empty() || !needs_followup_carryover(question) {
            return question.to_string();
        }
        let n_docs = (self.index.chunks.len().max(1)) as f32;
        let current_stems: HashSet<String> = parse_query_concepts(question)
            .into_iter()
            .map(|c| c.stem)
            .collect();

        let mut prior_entities: Vec<(f32, String)> = Vec::new();
        for c in parse_query_concepts(prev) {
            if self.subject_stems.contains(&c.raw)
                || self.subject_stems.contains(&c.stem)
                || current_stems.contains(&c.stem)
                || !is_hard_domain_anchor(&c)
            {
                continue;
            }
            if let Some(te) = self.lookup_term(&c.raw).or_else(|| self.lookup_term(&c.stem)) {
                let df = te.doc_freq as f32;
                let idf = (1.0 + (n_docs - df + 0.5) / (df + 0.5)).ln();
                if idf >= 1.2 {
                    prior_entities.push((idf, c.raw));
                }
            }
        }
        prior_entities.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        if prior_entities.is_empty() {
            return question.to_string();
        }
        let carry: Vec<String> = prior_entities.into_iter().take(2).map(|(_, w)| w).collect();
        format!("{} ({})", question, carry.join(" "))
    }

    pub fn search(&self, question: &str, limit: usize) -> Vec<SearchHit> {
        self.search_with_context(question, None, limit)
    }

    pub fn search_with_context(
        &self,
        question: &str,
        prior_turn: Option<&str>,
        limit: usize,
    ) -> Vec<SearchHit> {
        if self.is_refused_by_policy(question) || is_unanswerable_live_or_future_query(question) {
            return Vec::new();
        }

        let typo_fixed = self.apply_glossary_typo_snap_to_text(question);
        let contextualized = self.augment_with_prior_context(&typo_fixed, prior_turn);
        let mut concepts = parse_query_concepts(&contextualized);
        if concepts.is_empty() {
            return Vec::new();
        }

        // Also apply per-concept glossary snap if any token was missed by whitespace splitting
        for c in &mut concepts {
            if self.lookup_term(&c.raw).is_none() && self.lookup_term(&c.stem).is_none() {
                if let Some(snapped) = snap_typo_to_glossary(&c.raw, &self.index.manifest.glossary) {
                    let s = snapped.to_string();
                    let st = stem_word(&s);
                    c.raw = s.clone();
                    c.stem = st.clone();
                    c.alternatives.insert(0, s.clone());
                    if st != s && !c.alternatives.contains(&st) {
                        c.alternatives.push(st.clone());
                    }
                    if let Some(grp) = concept_lookup().get(&s).or_else(|| concept_lookup().get(&st)) {
                        for g in grp {
                            if !c.alternatives.contains(g) {
                                c.alternatives.push(g.clone());
                            }
                        }
                    }
                }
            }
        }

        let n_docs = (self.index.chunks.len().max(1)) as f32;
        let avgdl = self.index.avg_chunk_tokens.max(1.0);
        let k1 = 1.35f32;
        let b = 0.65f32;

        let mut chunk_scores: HashMap<u32, f32> = HashMap::new();
        let mut chunk_concepts: HashMap<u32, HashSet<usize>> = HashMap::new();
        let mut chunk_exact_hits: HashMap<u32, u32> = HashMap::new();

        let mut concept_weights: Vec<f32> = Vec::with_capacity(concepts.len());
        let mut non_subject_indices: Vec<usize> = Vec::new();
        let mut hard_oov_anchors = 0usize;

        for (c_idx, concept) in concepts.iter().enumerate() {
            let is_subject = self.subject_stems.contains(&concept.raw)
                || self.subject_stems.contains(&concept.stem);

            let primary_entry = self
                .lookup_term(&concept.raw)
                .or_else(|| self.lookup_term(&concept.stem));

            let mut alt_postings: HashMap<u32, (f32, bool)> = HashMap::new();
            let mut min_df: Option<u32> = primary_entry.map(|e| e.doc_freq);

            for (a_idx, alt) in concept.alternatives.iter().enumerate() {
                let Some(te) = self.lookup_term(alt) else {
                    continue;
                };
                if min_df.is_none() {
                    min_df = Some(te.doc_freq);
                }
                let start = te.postings_offset as usize;
                let end = start + (te.postings_len as usize);
                if end > self.index.postings.len() {
                    continue;
                }
                let is_primary = a_idx <= 1;
                let syn_discount = if is_primary { 1.0 } else { 0.72 };
                for p in decode_postings(&self.index.postings[start..end]) {
                    let field_mult: f32 = (if p.fields & FIELD_BODY != 0 { 1.0 } else { 0.0 })
                        + (if p.fields & FIELD_SCOPE != 0 { 2.4 } else { 0.0 })
                        + (if p.fields & FIELD_PATH != 0 { 2.1 } else { 0.0 });
                    let exact_bonus = if is_primary && (p.fields & FIELD_EXACT != 0) {
                        1.25
                    } else {
                        1.0
                    };
                    let eff_tf = (p.tf as f32) * field_mult.max(0.8) * syn_discount * exact_bonus;
                    let entry = alt_postings.entry(p.chunk_id).or_insert((0.0, false));
                    if eff_tf > entry.0 {
                        entry.0 = eff_tf;
                    }
                    if is_primary && (p.fields & FIELD_EXACT != 0) {
                        entry.1 = true;
                    }
                }
            }

            let idf = match min_df {
                Some(df) => {
                    let df_f = df as f32;
                    (1.0 + (n_docs - df_f + 0.5) / (df_f + 0.5)).ln().max(0.15)
                }
                None => {
                    if !is_subject && is_hard_domain_anchor(concept) {
                        hard_oov_anchors += 1;
                    }
                    1.5
                }
            };

            let weight = if is_subject { idf * 0.25 } else { idf };
            concept_weights.push(weight);
            if !is_subject {
                non_subject_indices.push(c_idx);
            }

            for (chunk_id, (eff_tf, is_exact)) in alt_postings {
                let dl = self
                    .index
                    .chunks
                    .get(chunk_id as usize)
                    .map(|c| c.token_count as f32)
                    .unwrap_or(avgdl);
                let norm = k1 * (1.0 - b + b * (dl / avgdl));
                let bm25 = weight * ((eff_tf * (k1 + 1.0)) / (eff_tf + norm));
                *chunk_scores.entry(chunk_id).or_insert(0.0) += bm25;
                chunk_concepts.entry(chunk_id).or_default().insert(c_idx);
                if is_exact {
                    *chunk_exact_hits.entry(chunk_id).or_insert(0) += 1;
                }
            }
        }

        if chunk_scores.is_empty() {
            return Vec::new();
        }

        let is_overview_query =
            is_project_overview_question(&contextualized, &non_subject_indices, &concepts);
        let asks_about_tests = concepts
            .iter()
            .any(|c| c.stem.starts_with("test") || c.stem.starts_with("spec"));
        let wants_version_or_number = concepts.iter().any(|c| {
            matches!(
                c.stem.as_str(),
                "version" | "small" | "larg" | "min" | "max" | "limit" | "long" | "hour" | "day" | "slot"
            )
        });

        let mut candidates: Vec<(u32, f32)> = chunk_scores
            .into_iter()
            .map(|(cid, mut score)| {
                let cmeta = &self.index.chunks[cid as usize];
                let fmeta = &self.index.files[cmeta.file_id as usize];
                let covered = chunk_concepts.get(&cid).map(|s| s.len()).unwrap_or(0);
                let exacts = *chunk_exact_hits.get(&cid).unwrap_or(&0);

                let non_subj_cov = chunk_concepts
                    .get(&cid)
                    .map(|s| {
                        s.iter()
                            .filter(|&&i| non_subject_indices.contains(&i))
                            .count()
                    })
                    .unwrap_or(0);
                score += (non_subj_cov as f32) * 1.55
                    + (covered as f32) * 0.35
                    + (exacts as f32) * 0.6;

                match cmeta.kind {
                    ChunkKind::Faq => score += 2.1,
                    ChunkKind::FactCard => score += 1.65,
                    ChunkKind::Doc => score += 1.4,
                    ChunkKind::Ui => score += 1.15,
                    ChunkKind::Signature => score += 0.7,
                    ChunkKind::Config => score += 0.5,
                    ChunkKind::Code => {}
                    ChunkKind::Test => {}
                }
                let is_readme = fmeta.path.eq_ignore_ascii_case("README.md")
                    || fmeta.path == "Docs > Overview";
                if is_readme {
                    score += if is_overview_query && (cmeta.start_line <= 55) {
                        16.0
                    } else {
                        1.2
                    };
                }
                if !asks_about_tests
                    && (cmeta.kind == ChunkKind::Test || is_test_file_path(&fmeta.path))
                {
                    score *= 0.66;
                }
                (cid, score)
            })
            .collect();

        candidates.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        candidates.truncate(24);

        if !passes_abstention_gate(
            &concepts,
            &non_subject_indices,
            &concept_weights,
            hard_oov_anchors,
            &candidates,
            &chunk_concepts,
            is_overview_query,
        ) {
            return Vec::new();
        }

        let hide_paths = self
            .index
            .manifest
            .depth
            .hides_internal_paths(self.index.manifest.citation_policy);

        let mut refined: Vec<SearchHit> = Vec::new();
        for (cid, base_score) in candidates {
            let Ok(raw_payload) = self.read_chunk_raw(cid) else {
                continue;
            };
            let cmeta = &self.index.chunks[cid as usize];
            let fmeta = &self.index.files[cmeta.file_id as usize];
            let numbered = decode_numbered_lines(&raw_payload);
            if numbered.is_empty() {
                continue;
            }

            let (raw_start, raw_end, snippet, window_bonus) =
                select_best_window(&numbered, &concepts, wants_version_or_number, cmeta.kind);
            if snippet.is_empty() {
                continue;
            }

            let (start_line, end_line) = if hide_paths {
                (0, 0)
            } else {
                (raw_start, raw_end)
            };
            let final_score = base_score + window_bonus;
            let url = self.build_source_url(&fmeta.path, start_line, end_line);
            let citation = self.format_citation(
                &fmeta.path,
                &cmeta.scope,
                start_line,
                end_line,
                url.as_deref(),
            );
            refined.push(SearchHit {
                pack_slug: self.index.manifest.slug.clone(),
                path: fmeta.path.clone(),
                start_line,
                end_line,
                kind: cmeta.kind.label().to_string(),
                scope: cmeta.scope.clone(),
                text: snippet,
                score: final_score,
                citation,
                url,
            });
        }

        refined.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));

        // Reciprocal Rank Fusion (RRF): blend BM25F rank with character 3-gram paraphrase similarity
        if refined.len() > 1 {
            let q_trigrams = char_trigrams(&contextualized);
            if !q_trigrams.is_empty() {
                let mut tri_ranked: Vec<(usize, f32)> = refined
                    .iter()
                    .enumerate()
                    .map(|(idx, h)| {
                        let doc_tri = char_trigrams(&format!("{} {}", h.scope, h.text));
                        (idx, trigram_dice(&q_trigrams, &doc_tri))
                    })
                    .collect();
                tri_ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

                let mut tri_pos = vec![0usize; refined.len()];
                for (rank, &(orig_idx, _)) in tri_ranked.iter().enumerate() {
                    tri_pos[orig_idx] = rank;
                }

                let mut rrf_order: Vec<(usize, f32)> = (0..refined.len())
                    .map(|bm25_rank| {
                        let t_rank = tri_pos[bm25_rank];
                        let rrf = (1.0 / (10.0 + bm25_rank as f32)) + (0.12 / (25.0 + t_rank as f32));
                        (bm25_rank, rrf)
                    })
                    .collect();
                rrf_order.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
                let reordered: Vec<SearchHit> = rrf_order
                    .into_iter()
                    .map(|(idx, _)| refined[idx].clone())
                    .collect();
                refined = reordered;
            }
        }

        let mut selected: Vec<SearchHit> = Vec::new();
        for hit in refined {
            let overlaps = if hide_paths {
                selected
                    .iter()
                    .any(|e| e.path == hit.path && e.text == hit.text)
            } else {
                selected.iter().any(|existing| {
                    existing.path == hit.path
                        && hit.start_line <= existing.end_line.saturating_add(2)
                        && existing.start_line <= hit.end_line.saturating_add(2)
                })
            };
            if overlaps {
                continue;
            }
            selected.push(hit);
            if selected.len() >= limit {
                break;
            }
        }

        selected
    }
}

fn char_trigrams(text: &str) -> HashSet<[u8; 3]> {
    let norm: Vec<u8> = text
        .bytes()
        .map(|b| if b.is_ascii_alphanumeric() { b.to_ascii_lowercase() } else { b' ' })
        .collect();
    let mut set = HashSet::new();
    for w in norm.windows(3) {
        if w != [b' ', b' ', b' '] {
            set.insert([w[0], w[1], w[2]]);
        }
    }
    set
}

fn trigram_dice(a: &HashSet<[u8; 3]>, b: &HashSet<[u8; 3]>) -> f32 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let overlap = a.iter().filter(|g| b.contains(*g)).count() as f32;
    (2.0 * overlap) / ((a.len() + b.len()) as f32)
}

fn needs_followup_carryover(question: &str) -> bool {
    let words: Vec<String> = question
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if words.len() <= 4 {
        return true;
    }
    words.iter().any(|w| {
        matches!(
            w.as_str(),
            "it" | "its" | "that" | "those" | "these" | "they" | "them" | "there" | "this"
        )
    })
}

fn is_hard_domain_anchor(concept: &QueryConcept) -> bool {
    if concept.is_compound_literal {
        return true;
    }
    if concept.raw.len() < 3 {
        return false;
    }
    !FRAMING_STEMS.contains(&concept.stem.as_str())
        && !FRAMING_STEMS.contains(&concept.raw.as_str())
}

fn is_project_overview_question(
    question: &str,
    non_subject_indices: &[usize],
    concepts: &[QueryConcept],
) -> bool {
    let q = question.trim().to_ascii_lowercase();
    if q.starts_with("what is ")
        || q.starts_with("what does ")
        || q.contains("purpose of ")
        || q.contains("built on")
        || q.contains("based on")
        || q.contains("powered by")
    {
        let hard_non_subj = non_subject_indices
            .iter()
            .filter(|&&i| is_hard_domain_anchor(&concepts[i]))
            .count();
        return hard_non_subj <= 2;
    }
    false
}

fn passes_abstention_gate(
    concepts: &[QueryConcept],
    non_subject_indices: &[usize],
    concept_weights: &[f32],
    hard_oov_anchors: usize,
    candidates: &[(u32, f32)],
    chunk_concepts: &HashMap<u32, HashSet<usize>>,
    is_overview_query: bool,
) -> bool {
    if candidates.is_empty() {
        return false;
    }
    if is_overview_query && hard_oov_anchors == 0 {
        return true;
    }
    if hard_oov_anchors >= 2 {
        return false;
    }

    let eval_indices: &[usize] = if non_subject_indices.is_empty() {
        return true;
    } else {
        non_subject_indices
    };

    let mut top_union: HashSet<usize> = HashSet::new();
    let mut max_single_cov = 0usize;
    let mut max_single_idf = 0.0f32;
    for &(cid, _) in candidates.iter().take(3) {
        if let Some(set) = chunk_concepts.get(&cid) {
            let cnt = eval_indices.iter().filter(|i| set.contains(i)).count();
            let idf_sum: f32 = eval_indices
                .iter()
                .filter(|i| set.contains(i))
                .map(|&i| concept_weights[i])
                .sum();
            max_single_cov = max_single_cov.max(cnt);
            max_single_idf = max_single_idf.max(idf_sum);
            for &i in eval_indices {
                if set.contains(&i) {
                    top_union.insert(i);
                }
            }
        }
    }

    if hard_oov_anchors == 1 {
        let hard_total = eval_indices
            .iter()
            .filter(|&&i| is_hard_domain_anchor(&concepts[i]))
            .count();
        let hard_matched = eval_indices
            .iter()
            .filter(|&&i| is_hard_domain_anchor(&concepts[i]) && top_union.contains(&i))
            .count();
        if hard_matched * 2 <= hard_total || max_single_cov < 3 {
            return false;
        }
    }

    let hard_indices: Vec<usize> = eval_indices
        .iter()
        .copied()
        .filter(|&i| is_hard_domain_anchor(&concepts[i]))
        .collect();

    let total_eval = eval_indices.len();
    if total_eval == 1 {
        return max_single_cov >= 1;
    }
    if total_eval == 2 {
        let all_hard_covered =
            !hard_indices.is_empty() && hard_indices.iter().all(|i| top_union.contains(i));
        return top_union.len() >= 2
            || (max_single_cov == 1
                && hard_oov_anchors == 0
                && (all_hard_covered || max_single_idf >= 2.5));
    }

    if !hard_indices.is_empty() {
        let total_hard_idf: f32 = hard_indices.iter().map(|&i| concept_weights[i]).sum();
        let covered_hard_idf: f32 = hard_indices
            .iter()
            .filter(|i| top_union.contains(i))
            .map(|&i| concept_weights[i])
            .sum();
        let ratio = if total_hard_idf > 0.0 {
            covered_hard_idf / total_hard_idf
        } else {
            0.0
        };
        let min_cov = if hard_indices.len() <= 1 && hard_oov_anchors == 0 {
            1
        } else {
            2
        };
        if ratio < 0.48 || max_single_cov < min_cov {
            return false;
        }
        return true;
    }

    max_single_cov >= 2
}

fn select_best_window(
    numbered: &[(u32, &str)],
    concepts: &[QueryConcept],
    wants_number: bool,
    kind: ChunkKind,
) -> (u32, u32, String, f32) {
    let win_lines = match kind {
        ChunkKind::Faq | ChunkKind::FactCard | ChunkKind::Doc | ChunkKind::Ui => 13,
        ChunkKind::Signature | ChunkKind::Config | ChunkKind::Code | ChunkKind::Test => 12,
    };

    if numbered.len() <= win_lines {
        let start = numbered.first().unwrap().0;
        let end = numbered.last().unwrap().0;
        let text = join_window_lines(numbered, 740);
        let bonus = score_snippet_text(&text, concepts, wants_number);
        return (start, end, text, bonus);
    }

    let mut best_idx = 0usize;
    let mut best_end_idx = win_lines.min(numbered.len());
    let mut best_bonus = f32::MIN;

    for i in 0..numbered.len() {
        let j = (i + win_lines).min(numbered.len());
        let slice = &numbered[i..j];
        let text = join_window_lines(slice, 740);
        let bonus = score_snippet_text(&text, concepts, wants_number);
        if bonus > best_bonus {
            best_bonus = bonus;
            best_idx = i;
            best_end_idx = j;
        }
        if j == numbered.len() {
            break;
        }
    }

    let chosen = &numbered[best_idx..best_end_idx];
    let start = chosen.first().unwrap().0;
    let end = chosen.last().unwrap().0;
    let text = join_window_lines(chosen, 740);
    (start, end, text, best_bonus.max(0.0))
}

fn join_window_lines(lines: &[(u32, &str)], max_chars: usize) -> String {
    let mut out = String::new();
    for (_, text) in lines {
        let t = text.trim();
        if t.is_empty() {
            continue;
        }
        if !out.is_empty() {
            if out.len() + t.len() + 1 > max_chars {
                break;
            }
            out.push(' ');
        }
        out.push_str(t);
        if out.len() >= max_chars {
            let mut cut = max_chars;
            while cut > 0 && !out.is_char_boundary(cut) {
                cut -= 1;
            }
            out.truncate(cut);
            break;
        }
    }
    out
}

fn score_snippet_text(text: &str, concepts: &[QueryConcept], wants_number: bool) -> f32 {
    let lower = text.to_ascii_lowercase();
    let terms: HashSet<String> = extract_index_terms(text).into_iter().map(|t| t.term).collect();
    let mut bonus = 0.0f32;
    for c in concepts {
        if lower.contains(&c.raw) {
            bonus += if c.is_compound_literal { 3.2 } else { 1.1 };
        } else if c.alternatives.iter().any(|a| terms.contains(a)) {
            bonus += 0.65;
        }
    }
    if wants_number && text.chars().any(|ch| ch.is_ascii_digit()) {
        bonus += 1.4;
    }
    bonus
}

pub fn is_unanswerable_live_or_future_query(question: &str) -> bool {
    let lower = question.to_ascii_lowercase();
    let has_future = ["next ", "upcoming ", "future ", "unreleased "]
        .iter()
        .any(|w| lower.contains(w));
    let has_release = ["version", "release", "update", "eta"]
        .iter()
        .any(|w| lower.contains(w));
    if has_future && has_release {
        return true;
    }
    if (lower.contains("my personal ") || lower.contains("on my server"))
        && lower.contains("right now")
    {
        return true;
    }
    if lower.contains("last weekend")
        || lower.contains("yesterday")
        || (lower.contains("right now") && lower.contains("how many gigabytes"))
    {
        return true;
    }
    false
}

pub fn inflate_bytes(compressed: &[u8]) -> Result<Vec<u8>, String> {
    let mut dec = DeflateDecoder::new(compressed);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|e| format!("Deflate decompression error: {}", e))?;
    Ok(out)
}

fn percent_encode_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}
