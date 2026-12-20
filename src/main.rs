use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use lore::audit::audit_pack_with_credentials;
use lore::crypto::{load_public_key, save_keypair, DecryptCredentials, EncryptTarget};
use lore::eval::{load_eval_cases, query_remote_api, run_evaluation};
use lore::format::{CitationPolicy, DepthTier, PACK_EXTENSION};
use lore::llm::{download_cpu_model, CpuLlmClient, ManagedLlamaProcess, RagMode};
use lore::pack::{compile_pack, slugify, PackBuildOptions};
use lore::registry::PackRegistry;
use lore::search::LorePack;
use lore::server::{run_http_server, RagEngine};

fn env_or(keys: &[&str], default: &str) -> String {
    for &k in keys {
        if let Ok(v) = env::var(k) {
            if !v.trim().is_empty() {
                return v;
            }
        }
    }
    default.to_string()
}

fn env_opt(keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Ok(v) = env::var(k) {
            if !v.trim().is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn print_help() {
    println!(
        "\
lore: Depth-controlled knowledge pack compiler (.lore), auditor & CPU Project FAQ Agent

USAGE:
  lore <COMMAND> [OPTIONS]

COMMANDS:
  pack <SOURCE_DIR>          Compile a repository & docs into a depth-controlled .lore archive
  keygen                     Generate a hybrid ML-KEM-768 + X25519 post-quantum keypair
  audit <PACK.lore>          Verify zero leaked secrets, paths, or forbidden code in a .lore pack
  inspect <PACK.lore>        Inspect depth, policy, Fact Cards, glossary, and compression stats
  list                       List all .lore packs dynamically available in resources/
  search <QUESTION>          Retrieve structured Fact Cards & excerpts from loaded .lore packs
  ask <QUESTION>             Ask the FAQ Agent via CLI (extractive or steered CPU LLM)
  serve                      Run the OpenAI-compatible HTTP API watching resources/ dynamically
  download-model             Download & SHA-256 verify CPU GGUF preset ('small' 1.5B or 'tiny' 0.5B)
  eval                       Run citation, term, and abstention benchmarks against packs or HTTP API
  healthcheck                Probe local /health endpoint (for distroless container healthchecks)

DEPTH & PRIVACY OPTIONS (for 'lore pack'):
  --depth <TIER>             docs | surface | contracts | source | deep  (default: source)
                               - docs:      Markdown/guides/OpenAPI/Discussions Q&A only
                               - surface:   Proprietary-safe! Docs + UI labels/flags/routes/errors (ZERO code/paths)
                               - contracts: Surface + public SDK types & function signatures (ZERO bodies)
                               - source:    Full OSS docs + UI + configs + production code
                               - deep:      Source + test suites, CI workflows & build scripts
  --cite <POLICY>            exact | file-only | module | logical | none (default depends on --depth)
  --policy <lore.toml>       Load explicit policy manifest (auto-loads <repo>/lore.toml & .loreignore)
  --exclude <GLOB>           Exclude matching path glob (repeatable, e.g. 'src/billing/**')
  --redact <PATTERN>         Redact lines matching substring/pattern (repeatable)
  --refuse-topic <TOPIC>     Deterministically refuse questions matching topic (repeatable)
  --tone <STYLE>             concise-support | technical | friendly
  --escalation <TEXT>        Fallback help note appended when abstaining
  --distill                  Use connected LLM at build time to pre-generate distilled FAQ cards
  --distill-only             Keep ONLY distilled FAQs, Fact Cards & Docs (strip raw code/UI chunks)
  -o, --output <FILE.lore>   Output file (defaults to resources/<slug>.lore)
  --docs <PATH>              Include extra docs, OpenAPI JSON, or Discussions Q&A JSON (repeatable)
  --name <SLUG>              Pack model ID / slug (inferred from folder name if omitted)
  --title <TITLE>            Human-readable project title
  --repo-url <URL>           Optional GitHub/GitLab URL for exact line citations
  --ref <40-CHAR-SHA>        Matching Git commit SHA for permalink citations
  --facts <FACTS.json>       Optional compile-time verified FAQ anchor rules
  --encrypt-to <KEY.pub>     Seal .lore with hybrid ML-KEM-768 + X25519 + XChaCha20-Poly1305
  --encrypt-passphrase <PW>  Seal .lore with Argon2id + XChaCha20-Poly1305 (env: LORE_PASSPHRASE)

RUNTIME / SERVE OPTIONS:
  --resources <DIR>          Dynamic packs folder (env: LORE_RESOURCES, default: ./resources)
  --source <DIR>             Optional source repo to auto-pack on startup (env: LORE_SOURCE)
  --identity <KEY_FILE>      Hybrid PQC secret identity for encrypted packs (env: LORE_IDENTITY)
  --passphrase <PW>          Passphrase for encrypted packs (env: LORE_PASSPHRASE)
  --pack, --model <SLUG>     Target pack slug or 'auto' router (env: LORE_MODEL, default: auto)
  --mode <MODE>              auto | extractive | select | synthesize (env: LORE_MODE, default: auto)
  --bind <ADDR>              HTTP bind address (env: LORE_BIND, default: 127.0.0.1)
  --port <PORT>              HTTP bind port (env: LORE_PORT, default: 8080)
  --spawn-llama              Auto-spawn local CPU llama-server child process using --gguf"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return ExitCode::SUCCESS;
    }
    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        println!("lore {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    match dispatch(&args[0], &args[1..]) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {}", err);
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cmd: &str, rest: &[String]) -> Result<ExitCode, String> {
    match cmd {
        "pack" | "build" | "compile" => cmd_pack(rest),
        "keygen" => cmd_keygen(rest),
        "audit" | "verify" => cmd_audit(rest),
        "inspect" | "info" => cmd_inspect(rest),
        "list" | "packs" => cmd_list(rest),
        "search" | "retrieve" => cmd_search(rest),
        "ask" | "query" => cmd_ask(rest),
        "serve" => cmd_serve(rest),
        "download-model" => cmd_download_model(rest),
        "eval" => cmd_eval(rest),
        "healthcheck" => cmd_healthcheck(rest),
        other => Err(format!(
            "Unknown command '{}'. Run 'lore --help' for usage.",
            other
        )),
    }
}

fn cmd_pack(args: &[String]) -> Result<ExitCode, String> {
    let mut source_dir: Option<PathBuf> =
        env_opt(&["LORE_SOURCE", "ZIK_SOURCE", "RAG_SOURCE"]).map(PathBuf::from);
    let mut extra_docs: Vec<PathBuf> = Vec::new();
    let mut output_path: Option<PathBuf> = None;
    let mut policy_path: Option<PathBuf> = None;
    let mut slug: Option<String> = None;
    let mut title: Option<String> = None;
    let mut description: Option<String> = None;
    let mut depth: Option<DepthTier> = env_opt(&["LORE_DEPTH"])
        .map(|s| DepthTier::parse(&s))
        .transpose()?;
    let mut cite: Option<CitationPolicy> = env_opt(&["LORE_CITE"])
        .map(|s| CitationPolicy::parse(&s))
        .transpose()?;
    let mut tone: Option<String> = None;
    let mut escalation: Option<String> = None;
    let mut extra_excludes: Vec<String> = Vec::new();
    let mut extra_redacts: Vec<String> = Vec::new();
    let mut extra_refuse_topics: Vec<String> = Vec::new();
    let mut repo_url: Option<String> =
        env_opt(&["LORE_REPO_URL", "ZIK_REPO_URL", "RAG_REPO_URL"]);
    let mut source_ref: Option<String> =
        env_opt(&["LORE_SOURCE_REF", "ZIK_SOURCE_REF", "RAG_SOURCE_REF"]);
    let mut facts_path: Option<PathBuf> = None;
    let mut want_distill = false;
    let mut distill_only = false;
    let mut distill_max = 40usize;
    let mut encrypt_to_pub: Option<PathBuf> = env_opt(&["LORE_ENCRYPT_TO"]).map(PathBuf::from);
    let mut encrypt_pass: Option<String> = env_opt(&["LORE_PASSPHRASE"]);
    let resources_dir = PathBuf::from(env_or(
        &["LORE_RESOURCES", "ZIK_RESOURCES", "RAG_RESOURCES"],
        "resources",
    ));

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(ExitCode::SUCCESS);
            }
            "-o" | "--output" => {
                i += 1;
                output_path = Some(PathBuf::from(req_val(args, i, "--output")?));
            }
            "--docs" | "-d" => {
                i += 1;
                extra_docs.push(PathBuf::from(req_val(args, i, "--docs")?));
            }
            "--policy" => {
                i += 1;
                policy_path = Some(PathBuf::from(req_val(args, i, "--policy")?));
            }
            "--depth" => {
                i += 1;
                depth = Some(DepthTier::parse(req_val(args, i, "--depth")?)?);
            }
            "--cite" => {
                i += 1;
                cite = Some(CitationPolicy::parse(req_val(args, i, "--cite")?)?);
            }
            "--tone" => {
                i += 1;
                tone = Some(req_val(args, i, "--tone")?.to_string());
            }
            "--escalation" => {
                i += 1;
                escalation = Some(req_val(args, i, "--escalation")?.to_string());
            }
            "--exclude" => {
                i += 1;
                extra_excludes.push(req_val(args, i, "--exclude")?.to_string());
            }
            "--redact" => {
                i += 1;
                extra_redacts.push(req_val(args, i, "--redact")?.to_string());
            }
            "--refuse-topic" => {
                i += 1;
                extra_refuse_topics.push(req_val(args, i, "--refuse-topic")?.to_string());
            }
            "--distill" => want_distill = true,
            "--distill-only" => {
                want_distill = true;
                distill_only = true;
            }
            "--distill-max" => {
                i += 1;
                distill_max = req_val(args, i, "--distill-max")?
                    .parse::<usize>()
                    .map_err(|_| "--distill-max must be an integer".to_string())?;
            }
            "--name" | "--slug" => {
                i += 1;
                slug = Some(req_val(args, i, "--name")?.to_string());
            }
            "--title" => {
                i += 1;
                title = Some(req_val(args, i, "--title")?.to_string());
            }
            "--description" => {
                i += 1;
                description = Some(req_val(args, i, "--description")?.to_string());
            }
            "--repo-url" => {
                i += 1;
                repo_url = Some(req_val(args, i, "--repo-url")?.to_string());
            }
            "--ref" => {
                i += 1;
                source_ref = Some(req_val(args, i, "--ref")?.to_string());
            }
            "--facts" => {
                i += 1;
                facts_path = Some(PathBuf::from(req_val(args, i, "--facts")?));
            }
            "--encrypt-to" => {
                i += 1;
                encrypt_to_pub = Some(PathBuf::from(req_val(args, i, "--encrypt-to")?));
            }
            "--encrypt-passphrase" => {
                i += 1;
                encrypt_pass = Some(req_val(args, i, "--encrypt-passphrase")?.to_string());
            }
            val if !val.starts_with('-') => {
                source_dir = Some(PathBuf::from(val));
            }
            flag => return Err(format!("Unknown option '{}' for 'lore pack'", flag)),
        }
        i += 1;
    }

    let src = source_dir.ok_or_else(|| {
        "Usage: lore pack <SOURCE_DIR> [--depth surface|source|...] [-o resources/<name>.lore]"
            .to_string()
    })?;
    let canon = std::fs::canonicalize(&src)
        .map_err(|e| format!("Cannot resolve source '{}': {}", src.display(), e))?;
    let inferred_slug = slug
        .as_deref()
        .map(slugify)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let folder = canon
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("pack");
            let s = slugify(folder);
            if s.is_empty() {
                "pack".to_string()
            } else {
                s
            }
        });

    let out = output_path
        .unwrap_or_else(|| resources_dir.join(format!("{}.{}", inferred_slug, PACK_EXTENSION)));
    let distill_llm = if want_distill {
        Some(build_llm_from_env()?)
    } else {
        None
    };

    let encrypt_to = if let Some(ref pub_path) = encrypt_to_pub {
        Some(EncryptTarget::HybridPublicKey(load_public_key(pub_path)?))
    } else {
        encrypt_pass.map(EncryptTarget::Passphrase)
    };

    let opts = PackBuildOptions {
        source_dir: canon,
        extra_docs,
        output_path: out.clone(),
        policy_path,
        slug: Some(inferred_slug),
        title,
        description,
        depth,
        cite,
        tone,
        escalation,
        extra_excludes,
        extra_redacts,
        extra_refuse_topics,
        repo_url,
        source_ref,
        facts_path,
        distill_llm,
        distill_only,
        distill_max_chunks: distill_max,
        encrypt_to: encrypt_to.clone(),
    };

    let manifest = compile_pack(&opts)?;
    let pack_bytes = std::fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
    let ratio = if pack_bytes > 0 {
        (manifest.stats.raw_source_bytes as f64) / (pack_bytes as f64)
    } else {
        1.0
    };

    let encryption_label = match encrypt_to {
        Some(EncryptTarget::HybridPublicKey(_)) => "hybrid-mlkem768-x25519-xchacha20poly1305",
        Some(EncryptTarget::Passphrase(_)) => "argon2id-xchacha20poly1305",
        None => "none",
    };

    let report = serde_json::json!({
        "pack": manifest.slug,
        "title": manifest.title,
        "depth": manifest.depth.as_str(),
        "citation_policy": manifest.citation_policy.as_str(),
        "encryption": encryption_label,
        "output": out.to_string_lossy(),
        "pack_bytes": pack_bytes,
        "pack_kb": (pack_bytes as f64 / 1024.0 * 10.0).round() / 10.0,
        "raw_source_bytes": manifest.stats.raw_source_bytes,
        "compression_ratio": (ratio * 100.0).round() / 100.0,
        "files": manifest.stats.file_count,
        "symbols": manifest.stats.symbol_count,
        "faqs": manifest.stats.faq_count,
        "fact_cards": manifest.stats.fact_card_count,
        "chunks": manifest.stats.chunk_count,
        "clusters": manifest.stats.cluster_count,
        "terms": manifest.stats.term_count,
        "glossary_terms": manifest.glossary.len(),
        "redacted_items": manifest.stats.redacted_items,
        "verified_facts": manifest.facts.len(),
        "revision": manifest.revision_hex,
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(ExitCode::SUCCESS)
}

fn cmd_keygen(args: &[String]) -> Result<ExitCode, String> {
    let mut identity_path = PathBuf::from("lore.key");
    let mut pub_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" | "--identity" => {
                i += 1;
                identity_path = PathBuf::from(req_val(args, i, "--output")?);
            }
            "--pub" => {
                i += 1;
                pub_path = Some(PathBuf::from(req_val(args, i, "--pub")?));
            }
            other => return Err(format!("Unknown option '{}' for 'lore keygen'", other)),
        }
        i += 1;
    }

    let pub_out = pub_path.unwrap_or_else(|| PathBuf::from(format!("{}.pub", identity_path.display())));
    let (_id, pk) = save_keypair(&identity_path, &pub_out)?;
    let report = serde_json::json!({
        "algorithm": pk.algorithm,
        "cipher": "XChaCha20-Poly1305 (256-bit) + HKDF-SHA256",
        "secret_identity": identity_path.to_string_lossy(),
        "public_recipient": pub_out.to_string_lossy(),
        "x25519_pk_hex": pk.x25519_pk_hex,
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    Ok(ExitCode::SUCCESS)
}

fn cmd_audit(args: &[String]) -> Result<ExitCode, String> {
    let mut pack_path: Option<PathBuf> = None;
    let mut dump_readable = false;
    let mut identity_path = env_opt(&["LORE_IDENTITY"]).map(PathBuf::from);
    let mut passphrase = env_opt(&["LORE_PASSPHRASE"]);

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--dump-readable" | "--dump" => dump_readable = true,
            "--identity" => {
                i += 1;
                identity_path = Some(PathBuf::from(req_val(args, i, "--identity")?));
            }
            "--passphrase" => {
                i += 1;
                passphrase = Some(req_val(args, i, "--passphrase")?.to_string());
            }
            p if !p.starts_with('-') => pack_path = Some(PathBuf::from(p)),
            other => return Err(format!("Unknown option '{}' for 'lore audit'", other)),
        }
        i += 1;
    }

    let path = pack_path
        .ok_or_else(|| "Usage: lore audit <PACK.lore> [--identity <key>] [--dump-readable]".to_string())?;
    let creds = DecryptCredentials::from_sources(identity_path.as_deref(), passphrase)?;
    let report = audit_pack_with_credentials(&path, dump_readable, &creds)?;
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if report.passed {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

fn cmd_inspect(args: &[String]) -> Result<ExitCode, String> {
    let mut pack_path: Option<PathBuf> = None;
    let mut identity_path = env_opt(&["LORE_IDENTITY"]).map(PathBuf::from);
    let mut passphrase = env_opt(&["LORE_PASSPHRASE"]);

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--identity" => {
                i += 1;
                identity_path = Some(PathBuf::from(req_val(args, i, "--identity")?));
            }
            "--passphrase" => {
                i += 1;
                passphrase = Some(req_val(args, i, "--passphrase")?.to_string());
            }
            p if !p.starts_with('-') => pack_path = Some(PathBuf::from(p)),
            other => return Err(format!("Unknown option '{}' for 'lore inspect'", other)),
        }
        i += 1;
    }
    let path = pack_path.ok_or_else(|| "Usage: lore inspect <PACK.lore> [--identity <key>]".to_string())?;
    let creds = DecryptCredentials::from_sources(identity_path.as_deref(), passphrase)?;
    let pack = LorePack::open_with_credentials(&path, &creds)?;
    let m = pack.manifest();
    let ratio = if pack.file_size > 0 {
        (m.stats.raw_source_bytes as f64) / (pack.file_size as f64)
    } else {
        1.0
    };
    let info = serde_json::json!({
        "format": format!("LORE v{}", pack.header.version),
        "encrypted": pack.encrypted,
        "slug": m.slug,
        "title": m.title,
        "depth": m.depth.as_str(),
        "citation_policy": m.citation_policy.as_str(),
        "description": m.description,
        "overview": m.overview,
        "steering": m.steering,
        "pack_bytes": pack.file_size,
        "pack_kb": (pack.file_size as f64 / 1024.0 * 10.0).round() / 10.0,
        "raw_source_bytes": m.stats.raw_source_bytes,
        "compressed_cluster_bytes": m.stats.compressed_cluster_bytes,
        "index_bytes": pack.header.index_len,
        "compression_ratio": (ratio * 100.0).round() / 100.0,
        "files": m.stats.file_count,
        "symbols": m.stats.symbol_count,
        "faqs": m.stats.faq_count,
        "fact_cards": m.stats.fact_card_count,
        "chunks": m.stats.chunk_count,
        "clusters": m.stats.cluster_count,
        "terms": m.stats.term_count,
        "glossary_terms": m.glossary.len(),
        "redacted_items": m.stats.redacted_items,
        "verified_facts": m.facts.len(),
        "languages": m.languages,
        "repo_url": m.repo_url,
        "source_ref": m.source_ref,
        "revision": m.revision_hex,
    });
    println!("{}", serde_json::to_string_pretty(&info).unwrap());
    Ok(ExitCode::SUCCESS)
}

fn cmd_list(args: &[String]) -> Result<ExitCode, String> {
    let mut resources = PathBuf::from(env_or(
        &["LORE_RESOURCES", "ZIK_RESOURCES", "RAG_RESOURCES"],
        "resources",
    ));
    let mut identity_path = env_opt(&["LORE_IDENTITY"]).map(PathBuf::from);
    let mut passphrase = env_opt(&["LORE_PASSPHRASE"]);
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--resources" | "-r" => {
                i += 1;
                resources = PathBuf::from(req_val(args, i, "--resources")?);
            }
            "--identity" => {
                i += 1;
                identity_path = Some(PathBuf::from(req_val(args, i, "--identity")?));
            }
            "--passphrase" => {
                i += 1;
                passphrase = Some(req_val(args, i, "--passphrase")?.to_string());
            }
            other => return Err(format!("Unknown option '{}' for 'lore list'", other)),
        }
        i += 1;
    }
    let creds = DecryptCredentials::from_sources(identity_path.as_deref(), passphrase)?;
    let reg = PackRegistry::new_with_credentials(resources, None, creds)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&reg.list_summaries()).unwrap()
    );
    Ok(ExitCode::SUCCESS)
}

fn cmd_search(args: &[String]) -> Result<ExitCode, String> {
    let mut resources = PathBuf::from(env_or(
        &["LORE_RESOURCES", "ZIK_RESOURCES", "RAG_RESOURCES"],
        "resources",
    ));
    let mut source_opt =
        env_opt(&["LORE_SOURCE", "ZIK_SOURCE", "RAG_SOURCE"]).map(PathBuf::from);
    let mut target_pack = env_or(&["LORE_MODEL", "ZIK_MODEL", "RAG_MODEL"], "auto");
    let mut limit = 6usize;
    let mut identity_path = env_opt(&["LORE_IDENTITY"]).map(PathBuf::from);
    let mut passphrase = env_opt(&["LORE_PASSPHRASE"]);
    let mut question_parts: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--resources" | "-r" => {
                i += 1;
                resources = PathBuf::from(req_val(args, i, "--resources")?);
            }
            "--source" => {
                i += 1;
                source_opt = Some(PathBuf::from(req_val(args, i, "--source")?));
            }
            "--pack" | "--model" | "-p" => {
                i += 1;
                target_pack = req_val(args, i, "--pack")?.to_string();
            }
            "--limit" | "-n" => {
                i += 1;
                limit = req_val(args, i, "--limit")?
                    .parse::<usize>()
                    .map_err(|_| "--limit must be a positive integer".to_string())?
                    .clamp(1, 25);
            }
            "--identity" => {
                i += 1;
                identity_path = Some(PathBuf::from(req_val(args, i, "--identity")?));
            }
            "--passphrase" => {
                i += 1;
                passphrase = Some(req_val(args, i, "--passphrase")?.to_string());
            }
            q if !q.starts_with('-') => question_parts.push(q.to_string()),
            other => return Err(format!("Unknown option '{}' for 'lore search'", other)),
        }
        i += 1;
    }

    let question = question_parts.join(" ");
    if question.trim().is_empty() {
        return Err(
            "Usage: lore search <QUESTION> [--pack <slug>] [--resources resources]".to_string(),
        );
    }

    let creds = DecryptCredentials::from_sources(identity_path.as_deref(), passphrase)?;
    let reg = prepare_registry(&resources, source_opt.as_deref(), Some(&target_pack), creds)?;
    let resolved = reg
        .search(&target_pack, &question, None, limit)
        .ok_or_else(|| format!("Pack '{}' not found in '{}'", target_pack, resources.display()))?;
    println!("{}", serde_json::to_string_pretty(&resolved.hits).unwrap());
    Ok(ExitCode::SUCCESS)
}

fn cmd_ask(args: &[String]) -> Result<ExitCode, String> {
    let mut resources = PathBuf::from(env_or(
        &["LORE_RESOURCES", "ZIK_RESOURCES", "RAG_RESOURCES"],
        "resources",
    ));
    let mut source_opt =
        env_opt(&["LORE_SOURCE", "ZIK_SOURCE", "RAG_SOURCE"]).map(PathBuf::from);
    let mut target_pack = env_or(&["LORE_MODEL", "ZIK_MODEL", "RAG_MODEL"], "auto");
    let mut mode_str = env_or(&["LORE_MODE", "ZIK_MODE", "RAG_MODE"], "auto");
    let mut json_out = false;
    let mut identity_path = env_opt(&["LORE_IDENTITY"]).map(PathBuf::from);
    let mut passphrase = env_opt(&["LORE_PASSPHRASE"]);
    let mut question_parts: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--resources" | "-r" => {
                i += 1;
                resources = PathBuf::from(req_val(args, i, "--resources")?);
            }
            "--source" => {
                i += 1;
                source_opt = Some(PathBuf::from(req_val(args, i, "--source")?));
            }
            "--pack" | "--model" | "-p" => {
                i += 1;
                target_pack = req_val(args, i, "--pack")?.to_string();
            }
            "--mode" | "-m" => {
                i += 1;
                mode_str = req_val(args, i, "--mode")?.to_string();
            }
            "--identity" => {
                i += 1;
                identity_path = Some(PathBuf::from(req_val(args, i, "--identity")?));
            }
            "--passphrase" => {
                i += 1;
                passphrase = Some(req_val(args, i, "--passphrase")?.to_string());
            }
            "--json" => json_out = true,
            q if !q.starts_with('-') => question_parts.push(q.to_string()),
            other => return Err(format!("Unknown option '{}' for 'lore ask'", other)),
        }
        i += 1;
    }

    let question = question_parts.join(" ");
    if question.trim().is_empty() {
        return Err(
            "Usage: lore ask <QUESTION> [--pack <slug>] [--mode auto|extractive|select|synthesize]"
                .to_string(),
        );
    }

    let mode = RagMode::parse(&mode_str)?;
    let creds = DecryptCredentials::from_sources(identity_path.as_deref(), passphrase)?;
    let reg = Arc::new(prepare_registry(
        &resources,
        source_opt.as_deref(),
        Some(&target_pack),
        creds,
    )?);
    let llm = build_llm_from_env()?;
    let auto_synth = env_or(&["LORE_AUTO_SYNTHESIZE", "ZIK_AUTO_SYNTHESIZE"], "0") == "1";
    let engine = RagEngine::new(reg, llm, mode, String::new(), auto_synth);
    let ans = engine.answer(&target_pack, &question)?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&ans).unwrap());
    } else {
        println!("{}", ans.content);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_serve(args: &[String]) -> Result<ExitCode, String> {
    let mut resources = PathBuf::from(env_or(
        &["LORE_RESOURCES", "ZIK_RESOURCES", "RAG_RESOURCES"],
        "resources",
    ));
    let mut source_opt =
        env_opt(&["LORE_SOURCE", "ZIK_SOURCE", "RAG_SOURCE"]).map(PathBuf::from);
    let mut bind = env_or(&["LORE_BIND", "ZIK_BIND", "RAG_BIND"], "127.0.0.1");
    let mut port: u16 = env_or(&["LORE_PORT", "ZIK_PORT", "RAG_PORT"], "8080")
        .parse()
        .map_err(|_| "Invalid port number".to_string())?;
    let mut mode_str = env_or(&["LORE_MODE", "ZIK_MODE", "RAG_MODE"], "auto");
    let default_alias = env_opt(&["LORE_MODEL", "ZIK_MODEL", "RAG_MODEL"]);
    let api_key = env_or(&["LORE_API_KEY", "ZIK_API_KEY", "RAG_API_KEY"], "");
    let mut spawn_llama = env_or(&["LORE_SPAWN_LLAMA", "ZIK_SPAWN_LLAMA"], "0") == "1";
    let mut llama_bin = PathBuf::from(env_or(
        &["LORE_LLAMA_BIN", "ZIK_LLAMA_BIN"],
        "llama-server",
    ));
    let mut gguf_path = PathBuf::from(env_or(
        &["LORE_GGUF", "ZIK_GGUF", "LLAMA_GGUF"],
        "models/qwen2.5-1.5b-instruct-q4_k_m.gguf",
    ));
    let llama_threads: u32 = env_or(&["LORE_LLAMA_THREADS", "ZIK_LLAMA_THREADS"], "2")
        .parse()
        .unwrap_or(2);
    let mut identity_path = env_opt(&["LORE_IDENTITY"]).map(PathBuf::from);
    let mut passphrase = env_opt(&["LORE_PASSPHRASE"]);

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--resources" | "-r" => {
                i += 1;
                resources = PathBuf::from(req_val(args, i, "--resources")?);
            }
            "--source" => {
                i += 1;
                source_opt = Some(PathBuf::from(req_val(args, i, "--source")?));
            }
            "--bind" => {
                i += 1;
                bind = req_val(args, i, "--bind")?.to_string();
            }
            "--port" => {
                i += 1;
                port = req_val(args, i, "--port")?
                    .parse()
                    .map_err(|_| "Invalid --port".to_string())?;
            }
            "--mode" | "-m" => {
                i += 1;
                mode_str = req_val(args, i, "--mode")?.to_string();
            }
            "--identity" => {
                i += 1;
                identity_path = Some(PathBuf::from(req_val(args, i, "--identity")?));
            }
            "--passphrase" => {
                i += 1;
                passphrase = Some(req_val(args, i, "--passphrase")?.to_string());
            }
            "--spawn-llama" => spawn_llama = true,
            "--llama-bin" => {
                i += 1;
                llama_bin = PathBuf::from(req_val(args, i, "--llama-bin")?);
                spawn_llama = true;
            }
            "--gguf" => {
                i += 1;
                gguf_path = PathBuf::from(req_val(args, i, "--gguf")?);
            }
            other => return Err(format!("Unknown option '{}' for 'lore serve'", other)),
        }
        i += 1;
    }

    let mode = RagMode::parse(&mode_str)?;
    let creds = DecryptCredentials::from_sources(identity_path.as_deref(), passphrase)?;
    let reg = Arc::new(prepare_registry(
        &resources,
        source_opt.as_deref(),
        default_alias.as_deref(),
        creds,
    )?);

    let llama_model = env_or(&["LORE_LLM_MODEL", "ZIK_LLM_MODEL", "LLAMA_MODEL"], "lore-cpu");
    let _managed_llama = if spawn_llama && mode != RagMode::Extractive {
        let local_port = 8081u16;
        println!(
            "Spawning local CPU llama-server ('{}', model='{}', threads={})...",
            llama_bin.display(),
            gguf_path.display(),
            llama_threads
        );
        Some(ManagedLlamaProcess::spawn(
            &llama_bin,
            &gguf_path,
            local_port,
            &llama_model,
            llama_threads,
        )?)
    } else {
        None
    };

    let llm = build_llm_from_env()?;
    let auto_synth = env_or(&["LORE_AUTO_SYNTHESIZE", "ZIK_AUTO_SYNTHESIZE"], "0") == "1" || spawn_llama;
    let engine = Arc::new(RagEngine::new(reg, llm, mode, api_key, auto_synth));
    run_http_server(&format!("{}:{}", bind, port), engine)?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_healthcheck(args: &[String]) -> Result<ExitCode, String> {
    let default_port = env_or(&["LORE_PORT", "ZIK_PORT", "RAG_PORT"], "8080");
    let url = args
        .first()
        .cloned()
        .unwrap_or_else(|| format!("http://127.0.0.1:{}/health", default_port));
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(3))
        .build();
    let resp = agent
        .get(&url)
        .call()
        .map_err(|e| format!("Healthcheck failed for '{}': {}", url, e))?;
    if resp.status() == 200 {
        Ok(ExitCode::SUCCESS)
    } else {
        Err(format!("Healthcheck returned HTTP {}", resp.status()))
    }
}

fn cmd_download_model(args: &[String]) -> Result<ExitCode, String> {
    let mut dir = PathBuf::from(env_or(
        &["LORE_MODELS_DIR", "ZIK_MODELS_DIR", "LLAMA_MODELS_DIR"],
        "models",
    ));
    let mut preset = "small".to_string();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--directory" | "-d" => {
                i += 1;
                dir = PathBuf::from(req_val(args, i, "--directory")?);
            }
            "--preset" | "--model" | "-p" => {
                i += 1;
                preset = req_val(args, i, "--preset")?.to_string();
            }
            other => {
                return Err(format!(
                    "Unknown option '{}' for 'lore download-model'",
                    other
                ))
            }
        }
        i += 1;
    }

    let path = download_cpu_model(&dir, &preset)?;
    println!("{}", path.display());
    Ok(ExitCode::SUCCESS)
}

fn cmd_eval(args: &[String]) -> Result<ExitCode, String> {
    let mut cases_path = PathBuf::from("eval/cases.json");
    let mut url_opt: Option<String> = None;
    let mut resources = PathBuf::from(env_or(
        &["LORE_RESOURCES", "ZIK_RESOURCES", "RAG_RESOURCES"],
        "resources",
    ));
    let mut source_opt =
        env_opt(&["LORE_SOURCE", "ZIK_SOURCE", "RAG_SOURCE"]).map(PathBuf::from);
    let mut target_pack = env_or(&["LORE_MODEL", "ZIK_MODEL", "RAG_MODEL"], "auto");
    let mut mode_str = "extractive".to_string();
    let mut min_score = 0.75f64;
    let mut require_model = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--cases" => {
                i += 1;
                cases_path = PathBuf::from(req_val(args, i, "--cases")?);
            }
            "--url" => {
                i += 1;
                url_opt = Some(req_val(args, i, "--url")?.to_string());
            }
            "--resources" | "-r" => {
                i += 1;
                resources = PathBuf::from(req_val(args, i, "--resources")?);
            }
            "--source" => {
                i += 1;
                source_opt = Some(PathBuf::from(req_val(args, i, "--source")?));
            }
            "--pack" | "--model" | "-p" => {
                i += 1;
                target_pack = req_val(args, i, "--pack")?.to_string();
            }
            "--mode" | "-m" => {
                i += 1;
                mode_str = req_val(args, i, "--mode")?.to_string();
            }
            "--min-score" => {
                i += 1;
                min_score = req_val(args, i, "--min-score")?
                    .parse::<f64>()
                    .map_err(|_| "--min-score must be between 0 and 1".to_string())?;
                if !(0.0..=1.0).contains(&min_score) {
                    return Err("--min-score must be between 0 and 1".to_string());
                }
            }
            "--require-model" => require_model = true,
            other => return Err(format!("Unknown option '{}' for 'lore eval'", other)),
        }
        i += 1;
    }

    let cases = load_eval_cases(&cases_path)?;
    let summary = if let Some(ref url) = url_opt {
        let api_key = env_or(&["LORE_API_KEY", "ZIK_API_KEY", "RAG_API_KEY"], "");
        run_evaluation(&cases, |q| query_remote_api(url, &target_pack, &api_key, q))?
    } else {
        let mode = RagMode::parse(&mode_str)?;
        let creds = DecryptCredentials::from_sources(
            env_opt(&["LORE_IDENTITY"]).map(PathBuf::from).as_deref(),
            env_opt(&["LORE_PASSPHRASE"]),
        )?;
        let reg = Arc::new(prepare_registry(
            &resources,
            source_opt.as_deref(),
            Some(&target_pack),
            creds,
        )?);
        let llm = build_llm_from_env()?;
        let engine = RagEngine::new(reg, llm, mode, String::new(), false);
        run_evaluation(&cases, |q| engine.answer(&target_pack, q))?
    };

    println!("{}", serde_json::to_string_pretty(&summary).unwrap());

    let score = (summary.passed as f64) / (summary.total.max(1) as f64);
    let all_abstentions_ok = summary.correct_abstentions == summary.unknown_total;
    let model_used = (summary.model_selected + summary.model_synthesized) > 0;
    if score < min_score || !all_abstentions_ok || (require_model && !model_used) {
        Ok(ExitCode::FAILURE)
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn prepare_registry(
    resources_dir: &Path,
    optional_source: Option<&Path>,
    default_alias: Option<&str>,
    creds: DecryptCredentials,
) -> Result<PackRegistry, String> {
    if let Some(src) = optional_source {
        if src.exists() {
            let canon = std::fs::canonicalize(src)
                .map_err(|e| format!("Invalid source path '{}': {}", src.display(), e))?;
            let inferred_slug = default_alias
                .filter(|a| *a != "auto" && *a != "all")
                .map(slugify)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    let folder = canon.file_name().and_then(|n| n.to_str()).unwrap_or("pack");
                    slugify(folder)
                });
            let out_lore = resources_dir.join(format!("{}.{}", inferred_slug, PACK_EXTENSION));
            let mut opts = PackBuildOptions::minimal(canon, out_lore);
            opts.slug = Some(inferred_slug);
            opts.repo_url = env_opt(&["LORE_REPO_URL", "ZIK_REPO_URL", "RAG_REPO_URL"]);
            opts.source_ref =
                env_opt(&["LORE_SOURCE_REF", "ZIK_SOURCE_REF", "RAG_SOURCE_REF"]);
            compile_pack(&opts)?;
        }
    }
    PackRegistry::new_with_credentials(
        resources_dir.to_path_buf(),
        default_alias.map(|s| s.to_string()),
        creds,
    )
}

fn build_llm_from_env() -> Result<CpuLlmClient, String> {
    let base_url = env_or(
        &["LORE_LLM_URL", "ZIK_LLM_URL", "LLAMA_URL"],
        "http://127.0.0.1:8081",
    );
    let model = env_or(
        &["LORE_LLM_MODEL", "ZIK_LLM_MODEL", "LLAMA_MODEL"],
        "lore-cpu",
    );
    let timeout: f32 = env_or(&["LORE_LLM_TIMEOUT", "ZIK_LLM_TIMEOUT", "RAG_LLM_TIMEOUT"], "8")
        .parse()
        .unwrap_or(8.0);
    CpuLlmClient::new(base_url, model, timeout)
}

fn req_val<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
    args.get(idx)
        .map(|s| s.as_str())
        .ok_or_else(|| format!("Expected value after '{}'", flag))
}
