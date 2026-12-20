use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use serde::Serialize;

use crate::crypto::DecryptCredentials;
use crate::format::{CitationPolicy, SourceRef, SteeringProfile, PACK_EXTENSION};
use crate::search::{LorePack, SearchHit};

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadedPackSummary {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub depth: String,
    pub citation_policy: String,
    pub encrypted: bool,
    pub signed: bool,
    pub signature_verified: Option<bool>,
    pub file_name: String,
    pub pack_bytes: u64,
    pub files: u32,
    pub symbols: u32,
    pub faqs: u32,
    pub fact_cards: u32,
    pub chunks: u32,
    pub clusters: u32,
    pub redacted_items: u32,
    pub raw_source_bytes: u64,
    pub compression_ratio: f32,
    pub revision: String,
}

pub struct ResolvedSearch {
    pub pack_slug: String,
    pub pack_title: String,
    pub citation_policy: CitationPolicy,
    pub steering: SteeringProfile,
    pub policy_refused: bool,
    pub hits: Vec<SearchHit>,
}

struct RegistryInner {
    packs_by_slug: BTreeMap<String, Arc<LorePack>>,
    file_to_slug: HashMap<PathBuf, (FileStamp, String)>,
    last_scan: Option<Instant>,
    generation: u64,
}

/// Thread-safe dynamic loader that watches `resources/` and hot-loads/swaps `.lore` files on the fly.
pub struct PackRegistry {
    resources_dir: PathBuf,
    default_alias: Option<String>,
    credentials: DecryptCredentials,
    inner: RwLock<RegistryInner>,
}

impl PackRegistry {
    pub fn new(resources_dir: PathBuf, default_alias: Option<String>) -> Result<Self, String> {
        Self::new_with_credentials(resources_dir, default_alias, DecryptCredentials::default())
    }

    pub fn new_with_credentials(
        resources_dir: PathBuf,
        default_alias: Option<String>,
        credentials: DecryptCredentials,
    ) -> Result<Self, String> {
        if !resources_dir.exists() {
            if let Err(e) = fs::create_dir_all(&resources_dir) {
                eprintln!(
                    "Warning: cannot create resources folder '{}' ({}); starting with 0 packs",
                    resources_dir.display(),
                    e
                );
            }
        }
        let reg = Self {
            resources_dir,
            default_alias: default_alias.filter(|s| !s.trim().is_empty()),
            credentials,
            inner: RwLock::new(RegistryInner {
                packs_by_slug: BTreeMap::new(),
                file_to_slug: HashMap::new(),
                last_scan: None,
                generation: 0,
            }),
        };
        if reg.resources_dir.exists() {
            reg.force_reload()?;
        }
        Ok(reg)
    }

    pub fn resources_dir(&self) -> &Path {
        &self.resources_dir
    }

    pub fn generation(&self) -> u64 {
        self.inner.read().unwrap().generation
    }

    pub fn refresh_if_needed(&self) {
        {
            let guard = self.inner.read().unwrap();
            if let Some(last) = guard.last_scan {
                if last.elapsed() < Duration::from_millis(1000) {
                    return;
                }
            }
        }
        let _ = self.scan_directory(false);
    }

    pub fn force_reload(&self) -> Result<usize, String> {
        self.scan_directory(true)
    }

    fn scan_directory(&self, strict: bool) -> Result<usize, String> {
        let entries = match fs::read_dir(&self.resources_dir) {
            Ok(rd) => rd,
            Err(e) => {
                if strict {
                    return Err(format!(
                        "Cannot read resources directory '{}': {}",
                        self.resources_dir.display(),
                        e
                    ));
                }
                return Ok(0);
            }
        };

        let mut disk_files: HashMap<PathBuf, FileStamp> = HashMap::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let is_lore = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case(PACK_EXTENSION))
                .unwrap_or(false);
            if !is_lore || !path.is_file() {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                disk_files.insert(
                    path,
                    FileStamp {
                        modified: meta.modified().ok(),
                        len: meta.len(),
                    },
                );
            }
        }

        {
            let guard = self.inner.read().unwrap();
            let unchanged = disk_files.len() == guard.file_to_slug.len()
                && disk_files.iter().all(|(p, stamp)| {
                    guard
                        .file_to_slug
                        .get(p)
                        .map(|(old_stamp, _)| old_stamp == stamp)
                        .unwrap_or(false)
                });
            if unchanged {
                drop(guard);
                let mut w = self.inner.write().unwrap();
                w.last_scan = Some(Instant::now());
                return Ok(w.packs_by_slug.len());
            }
        }

        let existing_map: HashMap<PathBuf, (FileStamp, String, Arc<LorePack>)> = {
            let guard = self.inner.read().unwrap();
            guard
                .file_to_slug
                .iter()
                .filter_map(|(p, (st, slug))| {
                    guard
                        .packs_by_slug
                        .get(slug)
                        .map(|pack| (p.clone(), (st.clone(), slug.clone(), Arc::clone(pack))))
                })
                .collect()
        };

        let mut next_packs: BTreeMap<String, Arc<LorePack>> = BTreeMap::new();
        let mut next_files: HashMap<PathBuf, (FileStamp, String)> = HashMap::new();

        let mut sorted_paths: Vec<(PathBuf, FileStamp)> = disk_files.into_iter().collect();
        sorted_paths.sort_by(|a, b| a.0.cmp(&b.0));

        for (path, stamp) in sorted_paths {
            if let Some((old_stamp, old_slug, old_pack)) = existing_map.get(&path) {
                if old_stamp == &stamp {
                    next_packs.insert(old_slug.clone(), Arc::clone(old_pack));
                    next_files.insert(path, (stamp, old_slug.clone()));
                    continue;
                }
            }
            match LorePack::open_with_credentials(&path, &self.credentials) {
                Ok(pack) => {
                    let slug = pack.manifest().slug.clone();
                    let arc = Arc::new(pack);
                    next_packs.insert(slug.clone(), arc);
                    next_files.insert(path, (stamp, slug));
                }
                Err(err) => {
                    if strict {
                        return Err(err);
                    }
                }
            }
        }

        let mut w = self.inner.write().unwrap();
        w.packs_by_slug = next_packs;
        w.file_to_slug = next_files;
        w.generation = w.generation.wrapping_add(1);
        w.last_scan = Some(Instant::now());
        Ok(w.packs_by_slug.len())
    }

    pub fn list_summaries(&self) -> Vec<LoadedPackSummary> {
        self.refresh_if_needed();
        let guard = self.inner.read().unwrap();
        guard
            .packs_by_slug
            .values()
            .map(|p| {
                let m = p.manifest();
                let ratio = if p.file_size > 0 {
                    (m.stats.raw_source_bytes as f32) / (p.file_size as f32)
                } else {
                    1.0
                };
                LoadedPackSummary {
                    slug: m.slug.clone(),
                    title: m.title.clone(),
                    description: m.description.clone(),
                    depth: m.depth.as_str().to_string(),
                    citation_policy: m.citation_policy.as_str().to_string(),
                    encrypted: p.encrypted,
                    signed: p.signed,
                    signature_verified: p.signature_verified,
                    file_name: p
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_string(),
                    pack_bytes: p.file_size,
                    files: m.stats.file_count,
                    symbols: m.stats.symbol_count,
                    faqs: m.stats.faq_count,
                    fact_cards: m.stats.fact_card_count,
                    chunks: m.stats.chunk_count,
                    clusters: m.stats.cluster_count,
                    redacted_items: m.stats.redacted_items,
                    raw_source_bytes: m.stats.raw_source_bytes,
                    compression_ratio: (ratio * 100.0).round() / 100.0,
                    revision: m.revision_hex.clone(),
                }
            })
            .collect()
    }

    pub fn model_ids(&self) -> Vec<String> {
        self.refresh_if_needed();
        let guard = self.inner.read().unwrap();
        let mut ids: Vec<String> = guard.packs_by_slug.keys().cloned().collect();
        if let Some(ref alias) = self.default_alias {
            if !ids.contains(alias) {
                ids.insert(0, alias.clone());
            }
        }
        if !ids.iter().any(|s| s == "auto") {
            ids.push("auto".to_string());
        }
        ids
    }

    pub fn has_model(&self, model: &str) -> bool {
        self.refresh_if_needed();
        if model == "auto" || model == "all" {
            return true;
        }
        if self.default_alias.as_deref() == Some(model) {
            return true;
        }
        let guard = self.inner.read().unwrap();
        guard.packs_by_slug.contains_key(model)
    }

    pub fn get_pack(&self, slug: &str) -> Option<Arc<LorePack>> {
        self.refresh_if_needed();
        let guard = self.inner.read().unwrap();
        if let Some(p) = guard.packs_by_slug.get(slug) {
            return Some(Arc::clone(p));
        }
        if self.default_alias.as_deref() == Some(slug) && guard.packs_by_slug.len() == 1 {
            return guard.packs_by_slug.values().next().cloned();
        }
        None
    }

    pub fn match_fact(
        &self,
        target_model: &str,
        question: &str,
    ) -> Option<(String, CitationPolicy, String, Vec<SourceRef>)> {
        self.refresh_if_needed();
        if let Some(pack) = self.get_pack(target_model) {
            if let Some((ans, srcs)) = pack.match_verified_fact(question) {
                return Some((
                    pack.manifest().slug.clone(),
                    pack.manifest().citation_policy,
                    ans,
                    srcs,
                ));
            }
            return None;
        }
        if target_model == "auto"
            || target_model == "all"
            || self.default_alias.as_deref() == Some(target_model)
        {
            let packs: Vec<Arc<LorePack>> = {
                let guard = self.inner.read().unwrap();
                guard.packs_by_slug.values().cloned().collect()
            };
            for p in &packs {
                if p.mentions_pack(question) {
                    if let Some((ans, srcs)) = p.match_verified_fact(question) {
                        return Some((
                            p.manifest().slug.clone(),
                            p.manifest().citation_policy,
                            ans,
                            srcs,
                        ));
                    }
                }
            }
            if packs.len() == 1 {
                if let Some((ans, srcs)) = packs[0].match_verified_fact(question) {
                    return Some((
                        packs[0].manifest().slug.clone(),
                        packs[0].manifest().citation_policy,
                        ans,
                        srcs,
                    ));
                }
            }
        }
        None
    }

    pub fn search(
        &self,
        target_model: &str,
        question: &str,
        prior_turn: Option<&str>,
        limit: usize,
    ) -> Option<ResolvedSearch> {
        self.refresh_if_needed();
        if let Some(pack) = self.get_pack(target_model) {
            let refused = pack.is_refused_by_policy(question);
            let hits = if refused {
                Vec::new()
            } else {
                pack.search_with_context(question, prior_turn, limit)
            };
            return Some(ResolvedSearch {
                pack_slug: pack.manifest().slug.clone(),
                pack_title: pack.manifest().title.clone(),
                citation_policy: pack.manifest().citation_policy,
                steering: pack.manifest().steering.clone(),
                policy_refused: refused,
                hits,
            });
        }

        if target_model != "auto"
            && target_model != "all"
            && self.default_alias.as_deref() != Some(target_model)
        {
            return None;
        }

        let packs: Vec<Arc<LorePack>> = {
            let guard = self.inner.read().unwrap();
            guard.packs_by_slug.values().cloned().collect()
        };
        if packs.is_empty() {
            return Some(ResolvedSearch {
                pack_slug: "auto".to_string(),
                pack_title: "Knowledge Base".to_string(),
                citation_policy: CitationPolicy::Exact,
                steering: default_steering(),
                policy_refused: false,
                hits: Vec::new(),
            });
        }
        if packs.len() == 1 {
            let p = &packs[0];
            let refused = p.is_refused_by_policy(question);
            let hits = if refused {
                Vec::new()
            } else {
                p.search_with_context(question, prior_turn, limit)
            };
            return Some(ResolvedSearch {
                pack_slug: p.manifest().slug.clone(),
                pack_title: p.manifest().title.clone(),
                citation_policy: p.manifest().citation_policy,
                steering: p.manifest().steering.clone(),
                policy_refused: refused,
                hits,
            });
        }

        // Check if any explicitly named pack refuses this topic
        for p in &packs {
            if p.mentions_pack(question) && p.is_refused_by_policy(question) {
                return Some(ResolvedSearch {
                    pack_slug: p.manifest().slug.clone(),
                    pack_title: p.manifest().title.clone(),
                    citation_policy: p.manifest().citation_policy,
                    steering: p.manifest().steering.clone(),
                    policy_refused: true,
                    hits: Vec::new(),
                });
            }
        }

        let mut best_pack: Option<(f32, Arc<LorePack>, Vec<SearchHit>)> = None;
        for p in &packs {
            if p.is_refused_by_policy(question) {
                continue;
            }
            let mut hits = p.search_with_context(question, prior_turn, limit);
            if hits.is_empty() {
                continue;
            }
            let mention_boost = if p.mentions_pack(question) { 4.5 } else { 0.0 };
            for h in &mut hits {
                h.score += mention_boost;
            }
            let top_score = hits[0].score;
            let take = match best_pack {
                None => true,
                Some((prev_best, _, _)) => top_score > prev_best,
            };
            if take {
                best_pack = Some((top_score, Arc::clone(p), hits));
            }
        }

        match best_pack {
            Some((_, p, hits)) => Some(ResolvedSearch {
                pack_slug: p.manifest().slug.clone(),
                pack_title: p.manifest().title.clone(),
                citation_policy: p.manifest().citation_policy,
                steering: p.manifest().steering.clone(),
                policy_refused: false,
                hits,
            }),
            None => Some(ResolvedSearch {
                pack_slug: "auto".to_string(),
                pack_title: "Knowledge Base".to_string(),
                citation_policy: CitationPolicy::Exact,
                steering: default_steering(),
                policy_refused: false,
                hits: Vec::new(),
            }),
        }
    }
}

fn default_steering() -> SteeringProfile {
    SteeringProfile {
        identity: "Project FAQ Knowledge Base".to_string(),
        tone: "concise-support".to_string(),
        escalation: None,
        refuse_topics: Vec::new(),
    }
}
