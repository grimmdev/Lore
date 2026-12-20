use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use crate::crypto::DecryptCredentials;
use crate::format::{decode_numbered_lines, ChunkKind, DepthTier};
use crate::policy::{looks_like_high_entropy_secret, scrub_line_with_policy};
use crate::search::LorePack;

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub pack_slug: String,
    pub depth: String,
    pub citation_policy: String,
    pub encrypted: bool,
    pub signed: bool,
    pub signature_verified: Option<bool>,
    pub passed: bool,
    pub files_inspected: usize,
    pub chunks_inspected: usize,
    pub terms_inspected: usize,
    pub hides_internal_paths: bool,
    pub chunk_kind_breakdown: BTreeMap<String, usize>,
    pub findings: Vec<String>,
}

/// Decompresses and audits every file entry, dictionary term, and cluster chunk in a `.lore` archive
/// to guarantee depth compliance and zero secret/code/path leakage before distributing a pack.
pub fn audit_pack(pack_path: &Path, dump_readable: bool) -> Result<AuditReport, String> {
    audit_pack_with_credentials(pack_path, dump_readable, &DecryptCredentials::default())
}

pub fn audit_pack_with_credentials(
    pack_path: &Path,
    dump_readable: bool,
    creds: &DecryptCredentials,
) -> Result<AuditReport, String> {
    let pack = LorePack::open_with_credentials(pack_path, creds)?;
    let m = pack.manifest();
    let hide_paths = m.depth.hides_internal_paths(m.citation_policy);

    let mut findings = Vec::new();
    let mut breakdown: BTreeMap<String, usize> = BTreeMap::new();

    // 1. Audit stored file directory entries against depth & path-hiding rules
    for f in &pack.index.files {
        let lower = f.path.to_ascii_lowercase();
        if hide_paths {
            for forbidden_ext in [
                ".rs", ".cs", ".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".java", ".cpp", ".c",
                ".rb", ".php", ".sql",
            ] {
                if lower.ends_with(forbidden_ext) {
                    findings.push(format!(
                        "PATH_LEAK: File entry '{}' exposes raw source extension in '{}' depth mode",
                        f.path,
                        m.depth.as_str()
                    ));
                }
            }
            if !f.symbols.is_empty() {
                findings.push(format!(
                    "SYMBOL_LEAK: File entry '{}' exposes {} internal code symbols in '{}' depth mode",
                    f.path,
                    f.symbols.len(),
                    m.depth.as_str()
                ));
            }
        }
    }

    // 2. Audit every stored chunk in every compressed cluster
    for (cid, cmeta) in pack.index.chunks.iter().enumerate() {
        *breakdown
            .entry(cmeta.kind.label().to_string())
            .or_insert(0) += 1;

        // Enforce strict ChunkKind boundaries for proprietary depth tiers
        match m.depth {
            DepthTier::Docs => {
                if !matches!(cmeta.kind, ChunkKind::Doc | ChunkKind::Faq | ChunkKind::FactCard) {
                    findings.push(format!(
                        "DEPTH_VIOLATION: Chunk #{} has kind '{}' inside 'docs' tier pack",
                        cid,
                        cmeta.kind.label()
                    ));
                }
            }
            DepthTier::Surface => {
                if matches!(
                    cmeta.kind,
                    ChunkKind::Code | ChunkKind::Signature | ChunkKind::Test
                ) {
                    findings.push(format!(
                        "DEPTH_VIOLATION: Chunk #{} has code/contract kind '{}' inside proprietary 'surface' pack",
                        cid,
                        cmeta.kind.label()
                    ));
                }
            }
            DepthTier::Contracts => {
                if matches!(cmeta.kind, ChunkKind::Code | ChunkKind::Test) {
                    findings.push(format!(
                        "DEPTH_VIOLATION: Chunk #{} contains implementation body kind '{}' inside 'contracts' pack",
                        cid,
                        cmeta.kind.label()
                    ));
                }
            }
            DepthTier::Source => {
                if cmeta.kind == ChunkKind::Test {
                    findings.push(format!(
                        "DEPTH_VIOLATION: Chunk #{} contains test code inside 'source' pack",
                        cid
                    ));
                }
            }
            DepthTier::Deep => {}
        }

        let raw = pack.read_chunk_raw(cid as u32)?;
        let lines = decode_numbered_lines(&raw);
        let file_label = pack
            .index
            .files
            .get(cmeta.file_id as usize)
            .map(|f| f.path.as_str())
            .unwrap_or("<unknown>");

        if dump_readable {
            println!(
                "--- Chunk #{} [{}] {} ({}) ---",
                cid,
                cmeta.kind.label(),
                file_label,
                cmeta.scope
            );
            for (ln, txt) in &lines {
                if *ln > 0 {
                    println!("  L{}: {}", ln, txt);
                } else {
                    println!("  {}", txt);
                }
            }
        }

        for (_, txt) in lines {
            let (_, would_redact) = scrub_line_with_policy(txt, &[], hide_paths);
            if would_redact {
                findings.push(format!(
                    "SECRET_LEAK: Chunk #{} ({}) contains unredacted credential or high-entropy literal",
                    cid, file_label
                ));
                break;
            }
        }
    }

    // 3. Audit inverted-index dictionary terms for high-entropy secret tokens
    for te in &pack.index.terms {
        if looks_like_high_entropy_secret(&te.term) {
            findings.push(format!(
                "INDEX_TERM_SECRET: Dictionary contains high-entropy token '{}'",
                te.term
            ));
        }
    }

    Ok(AuditReport {
        pack_slug: m.slug.clone(),
        depth: m.depth.as_str().to_string(),
        citation_policy: m.citation_policy.as_str().to_string(),
        encrypted: pack.encrypted,
        signed: pack.signed,
        signature_verified: pack.signature_verified,
        passed: findings.is_empty(),
        files_inspected: pack.index.files.len(),
        chunks_inspected: pack.index.chunks.len(),
        terms_inspected: pack.index.terms.len(),
        hides_internal_paths: hide_paths,
        chunk_kind_breakdown: breakdown,
        findings,
    })
}
