use std::collections::{BTreeMap, BTreeSet};

use crate::format::{encode_numbered_lines, ChunkKind, DepthTier};
use crate::ingest::{IngestedFile, RawChunk};

/// Builds cross-file Architecture & Call-Graph Fact Cards (zero C/tree-sitter dependencies).
/// - At `Contracts` tier: emits public type inheritance / interface implementation cards only.
/// - At `Source` / `Deep` tiers: also emits cross-file caller/dependency cards for services and types.
pub fn build_call_graph_cards(files: &[IngestedFile], depth: DepthTier) -> Vec<RawChunk> {
    if depth < DepthTier::Contracts || files.is_empty() {
        return Vec::new();
    }

    // 1. Collect known non-trivial type/service/controller symbols -> defining file_id
    let mut symbol_owner: BTreeMap<String, (u32, String)> = BTreeMap::new();
    for (fid, f) in files.iter().enumerate() {
        if f.kind == ChunkKind::Test {
            continue;
        }
        for sym in &f.symbols {
            if sym.len() >= 5 && is_pascal_or_service_symbol(sym) {
                symbol_owner
                    .entry(sym.clone())
                    .or_insert_with(|| (fid as u32, f.stored_path.clone()));
            }
        }
    }

    if symbol_owner.is_empty() {
        return Vec::new();
    }

    let mut callers_of: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut implements_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for f in files {
        if f.kind != ChunkKind::Code && f.kind != ChunkKind::Ui {
            continue;
        }
        for raw_line in &f.raw_lines {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with("//") {
                continue;
            }

            // Detect inheritance / interface implementation (`class Foo : Bar, IBaz` or `impl Trait for Foo`)
            if let Some((child, parents)) = detect_inheritance(trimmed) {
                for p in parents {
                    if p.len() >= 4 {
                        implements_map.entry(p).or_default().insert(child.clone());
                    }
                }
            }

            // In `Source` / `Deep` tiers, track which files reference/call which exported types/services
            if depth >= DepthTier::Source {
                for (sym, (_, owner_path)) in &symbol_owner {
                    if owner_path == &f.stored_path {
                        continue;
                    }
                    if contains_whole_ident(trimmed, sym) {
                        callers_of
                            .entry(sym.clone())
                            .or_default()
                            .insert(f.stored_path.clone());
                    }
                }
            }
        }
    }

    let mut cards = Vec::new();

    for (base, impls) in implements_map {
        if impls.is_empty() {
            continue;
        }
        let owner_fid = symbol_owner.get(&base).map(|x| x.0).unwrap_or(0);
        let list: Vec<String> = impls.into_iter().take(18).collect();
        let text = format!(
            "Architecture / Type Hierarchy: {} is implemented or extended by: {}.",
            base,
            list.join(", ")
        );
        cards.push(RawChunk {
            file_id: owner_fid,
            start_line: 1,
            end_line: 1,
            kind: ChunkKind::FactCard,
            scope: format!("Architecture :: {}", base),
            text: encode_numbered_lines(&[(1, text)]),
        });
    }

    if depth >= DepthTier::Source {
        for (sym, refs) in callers_of {
            if refs.is_empty() {
                continue;
            }
            let (owner_fid, owner_path) = &symbol_owner[&sym];
            let callers_list: Vec<String> = refs.into_iter().take(14).collect();
            let text = format!(
                "Call Graph / Cross-Reference: {} (defined in {}) is referenced or called by: {}.",
                sym,
                owner_path,
                callers_list.join(", ")
            );
            cards.push(RawChunk {
                file_id: *owner_fid,
                start_line: 1,
                end_line: 1,
                kind: ChunkKind::FactCard,
                scope: format!("Call Graph :: {}", sym),
                text: encode_numbered_lines(&[(1, text)]),
            });
        }
    }

    cards
}

fn is_pascal_or_service_symbol(s: &str) -> bool {
    let first = s.chars().next().unwrap_or('a');
    first.is_ascii_uppercase() && s.chars().any(|c| c.is_ascii_lowercase())
}

fn detect_inheritance(line: &str) -> Option<(String, Vec<String>)> {
    // Rust: `impl Trait for Struct`
    if let Some(rest) = line.strip_prefix("impl ") {
        if let Some((trait_part, struct_part)) = rest.split_once(" for ") {
            let tr = trait_part.split('<').next().unwrap_or("").trim();
            let st = struct_part
                .split(['{', '<', ' '])
                .next()
                .unwrap_or("")
                .trim();
            if is_valid_type_name(tr) && is_valid_type_name(st) {
                return Some((st.to_string(), vec![tr.to_string()]));
            }
        }
    }
    // C# / TS / Java: `public class Foo : Bar, IBaz` or `export class Foo extends Bar implements IBaz`
    if line.contains("class ") || line.contains("record ") {
        let after_kw = line
            .split("class ")
            .nth(1)
            .or_else(|| line.split("record ").nth(1))?;
        let child = after_kw
            .split([':', '{', '<', ' '])
            .next()
            .unwrap_or("")
            .trim();
        if !is_valid_type_name(child) {
            return None;
        }
        let bases_raw = if let Some((_, rhs)) = after_kw.split_once(" : ") {
            rhs
        } else if let Some((_, rhs)) = after_kw.split_once(" extends ") {
            rhs
        } else if let Some((_, rhs)) = after_kw.split_once(" implements ") {
            rhs
        } else {
            return None;
        };
        let mut parents = Vec::new();
        for part in bases_raw.split('{').next().unwrap_or("").split([',', ' ']) {
            let clean = part.split('<').next().unwrap_or("").trim();
            if is_valid_type_name(clean)
                && !matches!(clean, "extends" | "implements" | "where" | "class")
            {
                parents.push(clean.to_string());
            }
        }
        if !parents.is_empty() {
            return Some((child.to_string(), parents));
        }
    }
    None
}

fn is_valid_type_name(s: &str) -> bool {
    s.len() >= 3
        && s.len() <= 64
        && s.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn contains_whole_ident(haystack: &str, needle: &str) -> bool {
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let before_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .map(|c| c.is_ascii_alphanumeric() || c == '_')
                .unwrap_or(false);
        let after_idx = abs + needle.len();
        let after_ok = after_idx >= haystack.len()
            || !haystack[after_idx..]
                .chars()
                .next()
                .map(|c| c.is_ascii_alphanumeric() || c == '_')
                .unwrap_or(false);
        if before_ok && after_ok {
            return true;
        }
        start = abs + needle.len();
    }
    false
}
