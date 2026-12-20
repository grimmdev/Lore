use serde::{Deserialize, Serialize};

pub const MAGIC: [u8; 4] = *b"LORE";
pub const FORMAT_VERSION: u32 = 2;
pub const HEADER_SIZE: usize = 64;
pub const TARGET_CLUSTER_BYTES: usize = 64 * 1024;
pub const PACK_EXTENSION: &str = "lore";

pub const FIELD_BODY: u8 = 0b0001;
pub const FIELD_SCOPE: u8 = 0b0010;
pub const FIELD_PATH: u8 = 0b0100;
pub const FIELD_EXACT: u8 = 0b1000;

/// Controls how deep into a repository the compiler packs content (critical for proprietary IP protection).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DepthTier {
    /// L0: Public Markdown/text documentation, FAQs, OpenAPI/Discussions docs only. Zero source/UI/config files.
    Docs = 0,
    /// L1: Proprietary-safe surface! Docs + extracted UI labels, CLI flags, config keys, public HTTP routes & error strings. Zero code bodies or internal file paths.
    Surface = 1,
    /// L2: SDK/API contracts! L1 + public types, structs, enums, traits, interfaces & function signatures. Zero private implementation bodies.
    Contracts = 2,
    /// L3: Full open-source knowledge! Docs + UI + configs + production source code (excludes unit tests).
    Source = 3,
    /// L4: Deep contributor knowledge! L3 + unit/integration test suites, CI/CD workflows, and build scripts.
    Deep = 4,
}

impl DepthTier {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "docs" | "doc" | "l0" | "0" => Ok(DepthTier::Docs),
            "surface" | "public" | "safe" | "l1" | "1" => Ok(DepthTier::Surface),
            "contracts" | "contract" | "api" | "sdk" | "l2" | "2" => Ok(DepthTier::Contracts),
            "source" | "code" | "oss" | "l3" | "3" => Ok(DepthTier::Source),
            "deep" | "full" | "all" | "l4" | "4" => Ok(DepthTier::Deep),
            other => Err(format!(
                "Invalid --depth '{}' (expected: docs, surface, contracts, source, or deep)",
                other
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            DepthTier::Docs => "docs",
            DepthTier::Surface => "surface",
            DepthTier::Contracts => "contracts",
            DepthTier::Source => "source",
            DepthTier::Deep => "deep",
        }
    }

    pub fn default_citation_policy(self) -> CitationPolicy {
        match self {
            DepthTier::Docs | DepthTier::Surface => CitationPolicy::Logical,
            DepthTier::Contracts => CitationPolicy::Module,
            DepthTier::Source | DepthTier::Deep => CitationPolicy::Exact,
        }
    }

    pub fn hides_internal_paths(self, cite: CitationPolicy) -> bool {
        matches!(self, DepthTier::Docs | DepthTier::Surface)
            && matches!(cite, CitationPolicy::Logical | CitationPolicy::None)
    }
}

/// Controls how citations are stored and rendered to users/bots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CitationPolicy {
    /// Full relative file path + exact line range (and optional GitHub permalink).
    Exact,
    /// Relative file path without line numbers.
    FileOnly,
    /// Logical module + symbol/section name without full directory path or line numbers.
    Module,
    /// Pure logical surface label (e.g. `Docs > Setup`, `Settings > Netplay`), with no repo paths stored or exposed.
    Logical,
    /// Omit source citations from bot text.
    None,
}

impl CitationPolicy {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "exact" | "lines" => Ok(CitationPolicy::Exact),
            "file" | "file-only" | "path" => Ok(CitationPolicy::FileOnly),
            "module" => Ok(CitationPolicy::Module),
            "logical" | "safe" | "masked" => Ok(CitationPolicy::Logical),
            "none" | "off" => Ok(CitationPolicy::None),
            other => Err(format!(
                "Invalid --cite '{}' (expected: exact, file-only, module, logical, or none)",
                other
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            CitationPolicy::Exact => "exact",
            CitationPolicy::FileOnly => "file-only",
            CitationPolicy::Module => "module",
            CitationPolicy::Logical => "logical",
            CitationPolicy::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum ChunkKind {
    Faq = 0,
    FactCard = 1,
    Doc = 2,
    Ui = 3,
    Config = 4,
    Signature = 5,
    Code = 6,
    Test = 7,
}

impl ChunkKind {
    pub fn label(self) -> &'static str {
        match self {
            ChunkKind::Faq => "faq",
            ChunkKind::FactCard => "fact-card",
            ChunkKind::Doc => "doc",
            ChunkKind::Ui => "ui",
            ChunkKind::Config => "config",
            ChunkKind::Signature => "contract",
            ChunkKind::Code => "code",
            ChunkKind::Test => "test",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceRef {
    pub path: String,
    #[serde(default)]
    pub start_line: u32,
    #[serde(default)]
    pub end_line: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactSpec {
    pub match_all: Vec<Vec<String>>,
    pub answer: String,
    pub anchors: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedFact {
    pub match_all: Vec<Vec<String>>,
    pub answer: String,
    pub sources: Vec<SourceRef>,
}

/// Embedded instructions & guardrails that steer the CPU model specifically for this project pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SteeringProfile {
    pub identity: String,
    pub tone: String,
    pub escalation: Option<String>,
    pub refuse_topics: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackStats {
    pub file_count: u32,
    pub symbol_count: u32,
    pub fact_card_count: u32,
    pub faq_count: u32,
    pub chunk_count: u32,
    pub cluster_count: u32,
    pub term_count: u32,
    pub redacted_items: u32,
    pub raw_source_bytes: u64,
    pub raw_chunk_bytes: u64,
    pub compressed_cluster_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackManifest {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub overview: String,
    pub depth: DepthTier,
    pub citation_policy: CitationPolicy,
    pub steering: SteeringProfile,
    pub glossary: Vec<String>,
    pub repo_url: Option<String>,
    pub source_ref: Option<String>,
    pub created_unix: u64,
    pub revision_hex: String,
    pub stats: PackStats,
    pub languages: Vec<(String, u32)>,
    pub facts: Vec<VerifiedFact>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMeta {
    /// Relative path (or logical masked label when `hides_internal_paths()` is active).
    pub path: String,
    pub lang: String,
    pub kind: ChunkKind,
    pub lines: u32,
    pub symbols: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkMeta {
    pub file_id: u32,
    pub start_line: u32,
    pub end_line: u32,
    pub kind: ChunkKind,
    pub scope: String,
    pub cluster_id: u32,
    pub cluster_offset: u32,
    pub byte_len: u32,
    pub token_count: u16,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ClusterEntry {
    pub offset: u64,
    pub compressed_len: u32,
    pub raw_len: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TermEntry {
    pub term: String,
    pub doc_freq: u32,
    pub postings_offset: u32,
    pub postings_len: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackIndex {
    pub manifest: PackManifest,
    pub files: Vec<FileMeta>,
    pub chunks: Vec<ChunkMeta>,
    pub clusters: Vec<ClusterEntry>,
    pub avg_chunk_tokens: f32,
    pub terms: Vec<TermEntry>,
    #[serde(skip)]
    pub postings: Vec<u8>,
}

impl PackIndex {
    pub fn to_binary_blob(&self) -> Result<Vec<u8>, String> {
        let manifest_json = serde_json::to_vec(&self.manifest)
            .map_err(|e| format!("Failed serializing PackManifest: {}", e))?;
        let mut buf = Vec::with_capacity(manifest_json.len() + self.chunks.len() * 20 + self.terms.len() * 14 + self.postings.len());
        buf.extend_from_slice(b"LIDX");
        write_varint(manifest_json.len() as u32, &mut buf);
        buf.extend_from_slice(&manifest_json);
        buf.extend_from_slice(&self.avg_chunk_tokens.to_le_bytes());

        // Files
        write_varint(self.files.len() as u32, &mut buf);
        for f in &self.files {
            write_str(&f.path, &mut buf);
            write_str(&f.lang, &mut buf);
            buf.push(f.kind as u8);
            write_varint(f.lines, &mut buf);
            write_varint(f.symbols.len() as u32, &mut buf);
            for s in &f.symbols {
                write_str(s, &mut buf);
            }
        }

        // Clusters (delta-encoded offsets)
        write_varint(self.clusters.len() as u32, &mut buf);
        let mut prev_off = 0u64;
        for c in &self.clusters {
            let delta = c.offset.saturating_sub(prev_off);
            prev_off = c.offset;
            write_varint_u64(delta, &mut buf);
            write_varint(c.compressed_len, &mut buf);
            write_varint(c.raw_len, &mut buf);
        }

        // Chunks
        write_varint(self.chunks.len() as u32, &mut buf);
        for ch in &self.chunks {
            write_varint(ch.file_id, &mut buf);
            write_varint(ch.start_line, &mut buf);
            write_varint(ch.end_line.saturating_sub(ch.start_line), &mut buf);
            buf.push(ch.kind as u8);
            write_str(&ch.scope, &mut buf);
            write_varint(ch.cluster_id, &mut buf);
            write_varint(ch.cluster_offset, &mut buf);
            write_varint(ch.byte_len, &mut buf);
            write_varint(ch.token_count as u32, &mut buf);
        }

        // Terms (prefix-free compact layout; postings_offset is reconstructed sequentially)
        write_varint(self.terms.len() as u32, &mut buf);
        for t in &self.terms {
            write_str(&t.term, &mut buf);
            write_varint(t.doc_freq, &mut buf);
            write_varint(t.postings_len, &mut buf);
        }

        write_varint(self.postings.len() as u32, &mut buf);
        buf.extend_from_slice(&self.postings);
        Ok(buf)
    }

    pub fn from_binary_blob(blob: &[u8]) -> Result<Self, String> {
        if blob.len() >= 4 && &blob[0..4] == b"LIDX" {
            return Self::decode_lidx(&blob[4..]);
        }
        // Fallback for legacy JSON-header PackIndex blobs
        if blob.len() < 4 {
            return Err("Corrupted .lore index blob".to_string());
        }
        let json_len = u32::from_le_bytes(blob[0..4].try_into().unwrap()) as usize;
        if 4 + json_len > blob.len() {
            return Err("Corrupted .lore index JSON length".to_string());
        }
        let mut idx: PackIndex = serde_json::from_slice(&blob[4..4 + json_len])
            .map_err(|e| format!("Failed decoding .lore index JSON: {}", e))?;
        idx.postings = blob[4 + json_len..].to_vec();
        Ok(idx)
    }

    fn decode_lidx(b: &[u8]) -> Result<Self, String> {
        let mut pos = 0usize;
        let m_len = read_varint(b, &mut pos).ok_or("Invalid LIDX manifest length")? as usize;
        if pos + m_len + 4 > b.len() {
            return Err("Truncated LIDX manifest".to_string());
        }
        let manifest: PackManifest = serde_json::from_slice(&b[pos..pos + m_len])
            .map_err(|e| format!("Invalid LIDX manifest JSON: {}", e))?;
        pos += m_len;

        let avg_chunk_tokens = f32::from_le_bytes(b[pos..pos + 4].try_into().unwrap());
        pos += 4;

        let file_count = read_varint(b, &mut pos).ok_or("Invalid LIDX file count")? as usize;
        let mut files = Vec::with_capacity(file_count);
        for _ in 0..file_count {
            let path = read_str(b, &mut pos)?;
            let lang = read_str(b, &mut pos)?;
            let kind = chunk_kind_from_u8(*b.get(pos).ok_or("EOF")?)?;
            pos += 1;
            let lines = read_varint(b, &mut pos).ok_or("EOF")?;
            let sym_cnt = read_varint(b, &mut pos).ok_or("EOF")? as usize;
            let mut symbols = Vec::with_capacity(sym_cnt);
            for _ in 0..sym_cnt {
                symbols.push(read_str(b, &mut pos)?);
            }
            files.push(FileMeta {
                path,
                lang,
                kind,
                lines,
                symbols,
            });
        }

        let cluster_count = read_varint(b, &mut pos).ok_or("EOF")? as usize;
        let mut clusters = Vec::with_capacity(cluster_count);
        let mut cur_off = 0u64;
        for _ in 0..cluster_count {
            let delta = read_varint_u64(b, &mut pos).ok_or("EOF")?;
            cur_off = cur_off.saturating_add(delta);
            let compressed_len = read_varint(b, &mut pos).ok_or("EOF")?;
            let raw_len = read_varint(b, &mut pos).ok_or("EOF")?;
            clusters.push(ClusterEntry {
                offset: cur_off,
                compressed_len,
                raw_len,
            });
        }

        let chunk_count = read_varint(b, &mut pos).ok_or("EOF")? as usize;
        let mut chunks = Vec::with_capacity(chunk_count);
        for _ in 0..chunk_count {
            let file_id = read_varint(b, &mut pos).ok_or("EOF")?;
            let start_line = read_varint(b, &mut pos).ok_or("EOF")?;
            let span = read_varint(b, &mut pos).ok_or("EOF")?;
            let kind = chunk_kind_from_u8(*b.get(pos).ok_or("EOF")?)?;
            pos += 1;
            let scope = read_str(b, &mut pos)?;
            let cluster_id = read_varint(b, &mut pos).ok_or("EOF")?;
            let cluster_offset = read_varint(b, &mut pos).ok_or("EOF")?;
            let byte_len = read_varint(b, &mut pos).ok_or("EOF")?;
            let token_count = read_varint(b, &mut pos).ok_or("EOF")? as u16;
            chunks.push(ChunkMeta {
                file_id,
                start_line,
                end_line: start_line.saturating_add(span),
                kind,
                scope,
                cluster_id,
                cluster_offset,
                byte_len,
                token_count,
            });
        }

        let term_count = read_varint(b, &mut pos).ok_or("EOF")? as usize;
        let mut terms = Vec::with_capacity(term_count);
        let mut p_off = 0u32;
        for _ in 0..term_count {
            let term = read_str(b, &mut pos)?;
            let doc_freq = read_varint(b, &mut pos).ok_or("EOF")?;
            let postings_len = read_varint(b, &mut pos).ok_or("EOF")?;
            terms.push(TermEntry {
                term,
                doc_freq,
                postings_offset: p_off,
                postings_len,
            });
            p_off = p_off.saturating_add(postings_len);
        }

        let postings_total = read_varint(b, &mut pos).ok_or("EOF")? as usize;
        if pos + postings_total > b.len() {
            return Err("Truncated LIDX postings".to_string());
        }
        let postings = b[pos..pos + postings_total].to_vec();

        Ok(Self {
            manifest,
            files,
            chunks,
            clusters,
            avg_chunk_tokens,
            terms,
            postings,
        })
    }
}

fn chunk_kind_from_u8(v: u8) -> Result<ChunkKind, String> {
    match v {
        0 => Ok(ChunkKind::Faq),
        1 => Ok(ChunkKind::FactCard),
        2 => Ok(ChunkKind::Doc),
        3 => Ok(ChunkKind::Ui),
        4 => Ok(ChunkKind::Config),
        5 => Ok(ChunkKind::Signature),
        6 => Ok(ChunkKind::Code),
        7 => Ok(ChunkKind::Test),
        other => Err(format!("Unknown ChunkKind {}", other)),
    }
}

fn write_str(s: &str, out: &mut Vec<u8>) {
    write_varint(s.len() as u32, out);
    out.extend_from_slice(s.as_bytes());
}

fn read_str(b: &[u8], pos: &mut usize) -> Result<String, String> {
    let len = read_varint(b, pos).ok_or("Invalid string varint")? as usize;
    if *pos + len > b.len() {
        return Err("String exceeds LIDX buffer".to_string());
    }
    let s = String::from_utf8_lossy(&b[*pos..*pos + len]).into_owned();
    *pos += len;
    Ok(s)
}

fn write_varint_u64(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push(((value as u8) & 0x7F) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_varint_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < bytes.len() {
        let b = bytes[*pos];
        *pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 70 {
            return None;
        }
    }
    None
}

#[derive(Debug, Clone, Copy)]
pub struct PackHeader {
    pub version: u32,
    pub revision: [u8; 32],
    pub index_offset: u64,
    pub index_len: u64,
    pub chunk_count: u32,
    pub cluster_count: u32,
}

impl PackHeader {
    pub fn encode(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4..8].copy_from_slice(&self.version.to_le_bytes());
        buf[8..40].copy_from_slice(&self.revision);
        buf[40..48].copy_from_slice(&self.index_offset.to_le_bytes());
        buf[48..56].copy_from_slice(&self.index_len.to_le_bytes());
        buf[56..60].copy_from_slice(&self.chunk_count.to_le_bytes());
        buf[60..64].copy_from_slice(&self.cluster_count.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8; HEADER_SIZE]) -> Result<Self, String> {
        if buf[0..4] != MAGIC {
            return Err("Invalid LORE magic header (not a .lore knowledge pack)".to_string());
        }
        let version = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        if version != FORMAT_VERSION {
            return Err(format!(
                "Unsupported .lore format version {} (expected {})",
                version, FORMAT_VERSION
            ));
        }
        let mut revision = [0u8; 32];
        revision.copy_from_slice(&buf[8..40]);
        let index_offset = u64::from_le_bytes(buf[40..48].try_into().unwrap());
        let index_len = u64::from_le_bytes(buf[48..56].try_into().unwrap());
        let chunk_count = u32::from_le_bytes(buf[56..60].try_into().unwrap());
        let cluster_count = u32::from_le_bytes(buf[60..64].try_into().unwrap());
        Ok(Self {
            version,
            revision,
            index_offset,
            index_len,
            chunk_count,
            cluster_count,
        })
    }
}

pub fn write_varint(mut value: u32, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push(((value as u8) & 0x7F) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub fn read_varint(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result = 0u32;
    let mut shift = 0u32;
    while *pos < bytes.len() {
        let b = bytes[*pos];
        *pos += 1;
        result |= ((b & 0x7F) as u32) << shift;
        if b & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 35 {
            return None;
        }
    }
    None
}

#[derive(Debug, Clone, Copy)]
pub struct Posting {
    pub chunk_id: u32,
    pub tf: u16,
    pub fields: u8,
}

pub fn encode_postings(items: &[Posting], out: &mut Vec<u8>) -> (u32, u32) {
    let start = out.len() as u32;
    let mut prev_id = 0u32;
    for (idx, p) in items.iter().enumerate() {
        let delta = if idx == 0 {
            p.chunk_id
        } else {
            p.chunk_id - prev_id
        };
        prev_id = p.chunk_id;
        write_varint(delta, out);
        let tf_capped = p.tf.min(4095) as u32;
        let packed = (tf_capped << 4) | ((p.fields & 0x0F) as u32);
        write_varint(packed, out);
    }
    let len = (out.len() as u32) - start;
    (start, len)
}

pub fn decode_postings(buf: &[u8]) -> Vec<Posting> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut current_id = 0u32;
    let mut first = true;
    while pos < buf.len() {
        let Some(delta) = read_varint(buf, &mut pos) else {
            break;
        };
        let Some(packed) = read_varint(buf, &mut pos) else {
            break;
        };
        current_id = if first {
            first = false;
            delta
        } else {
            current_id.saturating_add(delta)
        };
        let tf = ((packed >> 4) as u16).max(1);
        let fields = (packed & 0x0F) as u8;
        out.push(Posting {
            chunk_id: current_id,
            tf,
            fields,
        });
    }
    out
}

pub fn encode_numbered_lines(lines: &[(u32, String)]) -> String {
    let mut out = String::new();
    for (idx, (line_no, text)) in lines.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&line_no.to_string());
        out.push('\t');
        out.push_str(text);
    }
    out
}

pub fn decode_numbered_lines(payload: &str) -> Vec<(u32, &str)> {
    let mut out = Vec::new();
    for raw in payload.lines() {
        if let Some((num_str, rest)) = raw.split_once('\t') {
            if let Ok(ln) = num_str.parse::<u32>() {
                out.push((ln, rest));
                continue;
            }
        }
        if !raw.trim().is_empty() {
            out.push((1, raw));
        }
    }
    out
}
