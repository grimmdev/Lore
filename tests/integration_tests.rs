use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lore::audit::{audit_pack, audit_pack_with_credentials};
use lore::crypto::{save_keypair, DecryptCredentials, EncryptTarget, ENC_MAGIC};
use lore::format::DepthTier;
use lore::llm::{CpuLlmClient, RagMode};
use lore::pack::{compile_pack, PackBuildOptions};
use lore::registry::PackRegistry;
use lore::search::LorePack;
use lore::server::{serve_listener, RagEngine};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(1);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("lore_test_{}_{}_{}", prefix, ts, n));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn five_depth_tiers_proprietary_ip_protection_and_pack_auditor() {
    let tmp = make_temp_dir("depths");
    let repo = tmp.join("acme-cloud");
    fs::create_dir_all(repo.join("docs")).unwrap();
    fs::create_dir_all(repo.join("ui")).unwrap();
    fs::create_dir_all(repo.join("src/drm")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();

    // Policy file: exclude DRM folder, custom redact internal host, refuse "keygen"
    fs::write(
        repo.join("lore.toml"),
        r#"
title = "AcmeCloud"
tone = "concise-support"
escalation = "Contact support@acme.example for billing account issues."
exclude = ["src/drm/**"]
redact_patterns = ["vault-internal.acme.corp"]
refuse_topics = ["keygen", "crack license"]
"#,
    )
    .unwrap();

    fs::write(
        repo.join("README.md"),
        "# AcmeCloud\nAcmeCloud is an enterprise backup & snapshot orchestrator.\n",
    )
    .unwrap();

    fs::write(
        repo.join("docs/FAQ.md"),
        "# Frequently Asked Questions\n\n### How do I reset my vault passphrase?\nRun `acme vault-reset --confirm` from an authenticated admin shell.\n",
    )
    .unwrap();

    // OpenAPI spec
    fs::write(
        repo.join("docs/openapi.json"),
        r#"{
  "openapi": "3.0.0",
  "info": { "title": "Acme API", "version": "1.0" },
  "paths": {
    "/v1/snapshots": {
      "post": {
        "summary": "Trigger an immediate volume snapshot",
        "parameters": [
          { "name": "retention_days", "in": "query", "required": true }
        ]
      }
    }
  }
}"#,
    )
    .unwrap();

    // GitHub Discussions / Q&A JSON export
    fs::write(
        repo.join("docs/discussions.json"),
        r#"[
  {
    "title": "Does AcmeCloud support S3 Object Lock?",
    "answer": "Yes, enable Governance or Compliance mode under Bucket Retention Policies."
  }
]"#,
    )
    .unwrap();

    // React UI file with BOTH public UI labels AND private TypeScript implementation code
    fs::write(
        repo.join("ui/WebhookSection.tsx"),
        r#"
import React from 'react';
export const WebhookSection = ({ config }) => {
  const internalSigningSalt = computeProprietaryHmac(config);
  return (
    <div>
      <h3>Webhook Notifications</h3>
      <label>Webhook Delivery URL</label>
      <Input placeholder="https://hooks.acme.example/notify" description="Receives JSON alerts on snapshot failure." />
    </div>
  );
};
"#,
    )
    .unwrap();

    // Proprietary backend source with public surface facts (clamp limit + log error) AND secret algorithm/tokens
    fs::write(
        repo.join("src/billing_engine.rs"),
        r#"
/// Public plan tier configuration contract.
pub struct EnterpriseQuota {
    pub max_clusters: u32,
}

fn calculate_proprietary_margin(seats: i32) -> f64 {
    let clamped_seats = Math.Clamp(seats, 5, 250);
    let secret_algo_factor = 0.87319;
    let unlabeled_secret = "Xp9Km2Qv7Lw4Zn8Rt5Yb3Cf6Hj1Ds0Ga";
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let internal_host = "https://admin:hunter2@vault-internal.acme.corp/sync";
    Logger.LogWarning("Snapshot replication quorum lost during commit");
    (clamped_seats as f64) * secret_algo_factor
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("src/drm/license_validator.rs"),
        "pub fn verify_offline_dongle() { let magic = 424242; }\n",
    )
    .unwrap();

    fs::write(
        repo.join("tests/billing_tests.rs"),
        "#[test]\nfn test_margin_fixture_9911() { assert_eq!(1, 1); }\n",
    )
    .unwrap();

    fs::write(repo.join(".env"), "MASTER_DB_KEY=crimson_tiger_99887766").unwrap();

    // Compile all 5 depth tiers and audit every single one!
    for tier in [
        DepthTier::Docs,
        DepthTier::Surface,
        DepthTier::Contracts,
        DepthTier::Source,
        DepthTier::Deep,
    ] {
        let out_file = tmp.join(format!("acme-{}.lore", tier.as_str()));
        let mut opts = PackBuildOptions::minimal(repo.clone(), out_file.clone());
        opts.depth = Some(tier);
        compile_pack(&opts).expect("compile_pack succeeded");

        let report = audit_pack(&out_file, false).expect("audit_pack succeeded");
        assert!(
            report.passed,
            "Audit failed for tier {}: {:?}",
            tier.as_str(),
            report.findings
        );
    }

    // Verify `surface` (L1) proprietary protection in detail!
    let surface_pack = LorePack::open(&tmp.join("acme-surface.lore")).unwrap();
    assert!(surface_pack.manifest().depth == DepthTier::Surface);

    // 1. Secrets, excluded DRM module, and proprietary implementation code MUST NOT exist in `surface`!
    assert!(surface_pack.search("crimson_tiger_99887766", 5).is_empty());
    assert!(surface_pack.search("Xp9Km2Qv7Lw4Zn8Rt5Yb3Cf6Hj1Ds0Ga", 5).is_empty());
    assert!(surface_pack.search("vault-internal.acme.corp", 5).is_empty());
    assert!(surface_pack.search("verify_offline_dongle", 5).is_empty());
    assert!(surface_pack.search("secret_algo_factor 0.87319", 5).is_empty());
    assert!(surface_pack.search("computeProprietaryHmac", 5).is_empty());

    // 2. Internal file paths (.rs, .tsx) must be completely masked to logical labels!
    assert!(surface_pack
        .index
        .files
        .iter()
        .all(|f| !f.path.ends_with(".rs") && !f.path.ends_with(".tsx")));

    // 3. Yet all legitimate public customer FAQ questions succeed on `surface`!
    let faq_hits = surface_pack.search("How do I reset my vault passphrase?", 3);
    assert!(!faq_hits.is_empty());
    assert!(faq_hits[0].text.contains("vault-reset"));

    let openapi_hits = surface_pack.search("How do I trigger an immediate volume snapshot via API?", 3);
    assert!(!openapi_hits.is_empty());
    assert!(openapi_hits[0].text.contains("/v1/snapshots"));

    let disc_hits = surface_pack.search("Does AcmeCloud support S3 Object Lock?", 3);
    assert!(!disc_hits.is_empty());
    assert!(disc_hits[0].text.contains("Governance"));

    let ui_hits = surface_pack.search("Where do I configure the Webhook Delivery URL?", 3);
    assert!(!ui_hits.is_empty());
    assert!(ui_hits[0].text.contains("hooks.acme.example"));
    assert!(ui_hits[0].citation.starts_with("UI >"));

    let limit_hits = surface_pack.search("How small and how large can clamped seats be?", 3);
    assert!(!limit_hits.is_empty());
    assert!(limit_hits[0].text.contains("5") && limit_hits[0].text.contains("250"));

    let log_hits = surface_pack.search("Snapshot replication quorum lost during commit", 3);
    assert!(!log_hits.is_empty());

    // 4. Verify `contracts` (L2) includes public `EnterpriseQuota` struct but STILL hides `secret_algo_factor`
    let contracts_pack = LorePack::open(&tmp.join("acme-contracts.lore")).unwrap();
    assert!(!contracts_pack.search("EnterpriseQuota max_clusters", 3).is_empty());
    assert!(contracts_pack.search("secret_algo_factor 0.87319", 3).is_empty());

    // 5. Verify `source` (L3) excludes `billing_tests.rs` while `deep` (L4) includes it
    let source_pack = LorePack::open(&tmp.join("acme-source.lore")).unwrap();
    let deep_pack = LorePack::open(&tmp.join("acme-deep.lore")).unwrap();
    assert!(source_pack.search("test_margin_fixture_9911", 3).is_empty());
    assert!(!deep_pack.search("test_margin_fixture_9911", 3).is_empty());

    // 6. Policy forbidden topic refusal (`keygen`)
    assert!(surface_pack.is_refused_by_policy("Where can I download an AcmeCloud keygen?"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn typo_snap_multiturn_followup_hot_reload_and_grounding_verifier() {
    let tmp = make_temp_dir("agent");
    let res_dir = tmp.join("resources");
    fs::create_dir_all(&res_dir).unwrap();

    let repo_a = tmp.join("chronograph");
    fs::create_dir_all(&repo_a).unwrap();
    fs::write(
        repo_a.join("README.md"),
        "# Chronograph\nChronograph exports OpenTelemetry spans over UDP port 9411.\nConfigure pairing tokens inside `streamu.toml` for remote relay sync.\n",
    )
    .unwrap();
    let mut opts_a = PackBuildOptions::minimal(repo_a, res_dir.join("chronograph.lore"));
    opts_a.slug = Some("chronograph".to_string());
    opts_a.escalation = Some("See https://docs.chronograph.example for help.".to_string());
    compile_pack(&opts_a).unwrap();

    // Mock CPU LLM server that:
    // - On request 1: returns a valid grounded synthesis ("Chronograph exports spans on UDP port 9411.")
    // - On request 2: hallucinates an ungrounded port & CLI flag ("Use port 7777 with --hyper-warp.") -> must be rejected by grounding verifier!
    let mock_llm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let llm_port = mock_llm_listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let replies = [
            r#"{"choices":[{"message":{"content":"Chronograph exports OpenTelemetry spans on UDP port 9411."}}]}"#,
            r#"{"choices":[{"message":{"content":"Chronograph exports spans on port 7777 using --hyper-warp."}}]}"#,
        ];
        for reply in replies {
            if let Ok((mut sock, _)) = mock_llm_listener.accept() {
                let mut reader = BufReader::new(sock.try_clone().unwrap());
                let mut clen = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if line.to_ascii_lowercase().starts_with("content-length:") {
                        clen = line.split(':').nth(1).unwrap().trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; clen];
                let _ = reader.read_exact(&mut body);
                let _ = write!(
                    sock,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.len(),
                    reply
                );
            }
        }
    });

    let registry = Arc::new(PackRegistry::new(res_dir.clone(), None).unwrap());
    let llm = CpuLlmClient::new(
        format!("http://127.0.0.1:{}", llm_port),
        "lore-cpu".to_string(),
        3.0,
    )
    .unwrap();
    let engine = Arc::new(RagEngine::new(
        Arc::clone(&registry),
        llm,
        RagMode::Synthesize,
        "bot-key".to_string(),
        true,
    ));

    // 1. Glossary Typo Snap: "stremu" -> "streamu", "opentelemetri" -> "opentelemetry"
    let pack_ref = registry.get_pack("chronograph").unwrap();
    let typo_hits = pack_ref.search("Where do I configure stremu pairing tokens?", 3);
    assert!(!typo_hits.is_empty());
    assert!(typo_hits[0].text.contains("streamu.toml"));

    // 2. Grounded CPU synthesis succeeds when numbers match evidence
    let ans_valid = engine
        .answer("chronograph", "Which UDP port does Chronograph export OpenTelemetry spans on?")
        .unwrap();
    assert_eq!(ans_valid.strategy, "model-synthesized");
    assert!(ans_valid.content.contains("9411"));
    assert!(ans_valid.content.contains("Sources:"));

    // 3. Post-Generation Grounding Verifier catches hallucinated port 7777 / --hyper-warp!
    let ans_hallucinated = engine
        .answer("chronograph", "What port is used for OpenTelemetry spans in Chronograph?")
        .unwrap();
    assert_eq!(ans_hallucinated.strategy, "grounding-rejected-fallback");
    assert!(ans_hallucinated.content.contains("9411"));
    assert!(!ans_hallucinated.content.contains("7777"));

    // 4. Multi-turn HTTP conversation via OpenAI-compatible API (for llmanywhere / chat bots)
    let api_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let api_port = api_listener.local_addr().unwrap().port();
    let eng_http = Arc::new(RagEngine::new(
        Arc::clone(&registry),
        CpuLlmClient::new("http://127.0.0.1:9".to_string(), "none".to_string(), 0.5).unwrap(),
        RagMode::Extractive,
        "bot-key".to_string(),
        false,
    ));
    thread::spawn(move || {
        serve_listener(api_listener, eng_http);
    });

    // Drop a second pack into `resources/` dynamically to test multi-pack + multi-turn pronoun carryover!
    let repo_b = tmp.join("velox");
    fs::create_dir_all(&repo_b).unwrap();
    fs::write(
        repo_b.join("README.md"),
        "# VeloxQueue\nVeloxQueue replicates Redis streams.\n## Sentinel Failover\nSentinel failover promotes a replica after 4500ms of heartbeat silence.\n",
    )
    .unwrap();
    let mut opts_b = PackBuildOptions::minimal(repo_b, res_dir.join("velox.lore"));
    opts_b.slug = Some("velox".to_string());
    compile_pack(&opts_b).unwrap();
    registry.force_reload().unwrap();

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(5))
        .build();
    let base = format!("http://127.0.0.1:{}", api_port);

    // Turn 2 uses pronoun "it" referring to "Sentinel failover" from Turn 1!
    let multiturn_resp: serde_json::Value = agent
        .post(&format!("{}/v1/chat/completions", base))
        .set("Authorization", "Bearer bot-key")
        .send_json(serde_json::json!({
            "model": "velox",
            "messages": [
                {"role": "user", "content": "Tell me about Sentinel failover in VeloxQueue."},
                {"role": "assistant", "content": "VeloxQueue supports Sentinel failover for replicas."},
                {"role": "user", "content": "After how long of silence does it promote a replica?"}
            ]
        }))
        .unwrap()
        .into_json()
        .unwrap();

    assert_eq!(multiturn_resp["rag"]["abstained"], false);
    assert!(multiturn_resp["choices"][0]["message"]["content"]
        .as_str()
        .unwrap()
        .contains("4500ms"));

    // Escalation link is included when abstaining
    let abstain_resp: serde_json::Value = agent
        .post(&format!("{}/v1/chat/completions", base))
        .set("Authorization", "Bearer bot-key")
        .send_json(serde_json::json!({
            "model": "chronograph",
            "messages": [
                {"role": "user", "content": "Does Chronograph integrate with SAP HANA mainframe tape drives?"}
            ]
        }))
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(abstain_resp["rag"]["abstained"], true);
    assert!(abstain_resp["choices"][0]["message"]["content"]
        .as_str()
        .unwrap()
        .contains("docs.chronograph.example"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn offline_distill_only_and_markdown_table_propagation() {
    // Mock build-time LLM returning a distilled FAQ pair
    let distill_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dport = distill_listener.local_addr().unwrap().port();
    thread::spawn(move || {
        while let Ok((mut sock, _)) = distill_listener.accept() {
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let mut clen = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if line.to_ascii_lowercase().starts_with("content-length:") {
                    clen = line.split(':').nth(1).unwrap().trim().parse().unwrap_or(0);
                }
            }
            let mut discard = vec![0u8; clen];
            let _ = reader.read_exact(&mut discard);
            let reply = r#"{"choices":[{"message":{"content":"[{\"q\":\"What transport port does PulseMesh bind?\",\"a\":\"PulseMesh binds QUIC transport port 7443.\"}]"}}]}"#;
            let _ = write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply.len(),
                reply
            );
        }
    });

    let tmp = make_temp_dir("distill");
    let repo = tmp.join("pulsemesh");
    fs::create_dir_all(repo.join("src")).unwrap();

    // Large Markdown table (>25 rows) to verify column header propagation
    let mut table_doc = String::from("# PulseMesh\nPulseMesh binds QUIC transport port 7443.\n\n## Keymap\n| Device | Escape Key |\n|---|---|\n");
    for idx in 1..=28 {
        if idx == 27 {
            table_doc.push_str("| HyperDeck | Backspace |\n");
        } else {
            table_doc.push_str(&format!("| Deck{} | F{} |\n", idx, idx % 12 + 1));
        }
    }
    fs::write(repo.join("README.md"), table_doc).unwrap();
    fs::write(
        repo.join("src/internal.rs"),
        "pub fn internal_quic_loop() { let port = 7443; let secret_curve_const = 918273; }\n",
    )
    .unwrap();

    let out_lore = tmp.join("pulsemesh.lore");
    let mut opts = PackBuildOptions::minimal(repo, out_lore.clone());
    opts.distill_llm = Some(
        CpuLlmClient::new(
            format!("http://127.0.0.1:{}", dport),
            "distiller".to_string(),
            3.0,
        )
        .unwrap(),
    );
    opts.distill_only = true;
    opts.distill_max_chunks = 2;

    let manifest = compile_pack(&opts).unwrap();
    assert!(manifest.stats.faq_count >= 1);

    // With `--distill-only`, raw `src/internal.rs` code chunks (`secret_curve_const`) were stripped!
    let pack = LorePack::open(&out_lore).unwrap();
    assert!(pack.search("secret_curve_const", 3).is_empty());

    // Distilled FAQ card AND propagated Markdown table row #27 both retrieve cleanly!
    let q_hits = pack.search("What transport port does PulseMesh bind?", 3);
    assert!(!q_hits.is_empty());
    assert!(q_hits[0].text.contains("7443"));

    let t_hits = pack.search("Which Escape Key does HyperDeck use?", 3);
    assert!(!t_hits.is_empty());
    assert!(t_hits[0].text.contains("Backspace"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn hybrid_pqc_mlkem768_x25519_and_passphrase_encrypted_packs() {
    let tmp = make_temp_dir("pqc");
    let repo = tmp.join("vault-core");
    let res_dir = tmp.join("resources");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&res_dir).unwrap();

    fs::write(
        repo.join("README.md"),
        "# VaultCore\nVaultCore rotates quantum-safe KMS keys every 12 hours via gRPC port 8443.\n",
    )
    .unwrap();

    let id_path = tmp.join("bot.key");
    let pub_path = tmp.join("bot.key.pub");
    let (identity, pub_key) = save_keypair(&id_path, &pub_path).unwrap();

    let wrong_id_path = tmp.join("wrong.key");
    let wrong_pub_path = tmp.join("wrong.key.pub");
    let (wrong_identity, _) = save_keypair(&wrong_id_path, &wrong_pub_path).unwrap();

    // 1. Seal with Hybrid ML-KEM-768 + X25519 + XChaCha20-Poly1305
    let pqc_lore = res_dir.join("vault-pqc.lore");
    let mut opts = PackBuildOptions::minimal(repo.clone(), pqc_lore.clone());
    opts.slug = Some("vault-pqc".to_string());
    opts.encrypt_to = Some(EncryptTarget::HybridPublicKey(pub_key));
    compile_pack(&opts).unwrap();

    // File on disk must be LENC envelope and contain zero plaintext keywords
    let raw_disk = fs::read(&pqc_lore).unwrap();
    assert_eq!(&raw_disk[0..4], &ENC_MAGIC);
    assert!(!String::from_utf8_lossy(&raw_disk).contains("VaultCore"));
    assert!(!String::from_utf8_lossy(&raw_disk).contains("8443"));

    // Opening without key or with wrong key must fail
    assert!(LorePack::open(&pqc_lore).is_err());
    let wrong_creds = DecryptCredentials {
        identity: Some(wrong_identity),
        ..Default::default()
    };
    assert!(LorePack::open_with_credentials(&pqc_lore, &wrong_creds).is_err());

    // Tampering with ciphertext must fail AEAD Poly1305 verification
    let mut tampered = raw_disk.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xFF;
    let tampered_path = tmp.join("tampered.lore");
    fs::write(&tampered_path, &tampered).unwrap();
    let good_creds = DecryptCredentials {
        identity: Some(identity),
        ..Default::default()
    };
    assert!(LorePack::open_with_credentials(&tampered_path, &good_creds).is_err());

    // Correct hybrid PQC identity decrypts in-memory, audits cleanly, and serves queries via PackRegistry!
    let audit = audit_pack_with_credentials(&pqc_lore, false, &good_creds).unwrap();
    assert!(audit.passed);
    assert!(audit.encrypted);

    let reg = PackRegistry::new_with_credentials(res_dir.clone(), None, good_creds).unwrap();
    let resolved = reg
        .search("vault-pqc", "How often does VaultCore rotate KMS keys?", None, 3)
        .unwrap();
    assert!(!resolved.hits.is_empty());
    assert!(resolved.hits[0].text.contains("12 hours"));

    // 2. Seal with Argon2id + XChaCha20-Poly1305 passphrase
    let pass_lore = tmp.join("vault-pass.lore");
    let mut pass_opts = PackBuildOptions::minimal(repo, pass_lore.clone());
    pass_opts.slug = Some("vault-pass".to_string());
    pass_opts.encrypt_to = Some(EncryptTarget::Passphrase("correct-horse-pqc-battery".to_string()));
    compile_pack(&pass_opts).unwrap();

    let bad_pass = DecryptCredentials {
        passphrase: Some("wrong-passphrase".to_string()),
        ..Default::default()
    };
    assert!(LorePack::open_with_credentials(&pass_lore, &bad_pass).is_err());

    let ok_pass = DecryptCredentials {
        passphrase: Some("correct-horse-pqc-battery".to_string()),
        ..Default::default()
    };
    let opened = LorePack::open_with_credentials(&pass_lore, &ok_pass).unwrap();
    assert!(opened.encrypted);
    assert!(!opened.search("Which port does VaultCore use?", 3).is_empty());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn remote_url_parsing_and_github_policy_config() {
    use lore::policy::LorePolicy;
    use lore::remote::{is_remote_git_source, parse_github_slug, parse_owner_repo_pair};

    assert!(is_remote_git_source("https://github.com/pallets/flask"));
    assert!(is_remote_git_source("gh:BurntSushi/ripgrep"));
    assert!(is_remote_git_source("git@github.com:org/repo.git"));
    assert!(!is_remote_git_source("../JellyEmu"));

    assert_eq!(
        parse_github_slug("gh:Jellyfin-PG/JellyEmu"),
        Some(("Jellyfin-PG".to_string(), "JellyEmu".to_string(), None))
    );
    assert_eq!(
        parse_github_slug("https://github.com/pallets/flask/tree/3.0.x"),
        Some(("pallets".to_string(), "flask".to_string(), Some("3.0.x".to_string())))
    );
    assert_eq!(
        parse_owner_repo_pair("owner/repo"),
        Some(("owner".to_string(), "repo".to_string()))
    );

    let mut policy = LorePolicy::default();
    policy
        .parse_toml(
            r#"
github_repo = "acme/widget"
github_issues = "closed"
github_discussions = true
max_issues = 45
"#,
        )
        .unwrap();
    assert_eq!(policy.github_repo.as_deref(), Some("acme/widget"));
    assert_eq!(policy.github_issues.as_deref(), Some("closed"));
    assert!(policy.github_discussions);
    assert_eq!(policy.max_issues, Some(45));
}

#[test]
fn hybrid_pqc_signing_call_graph_mcp_and_ui_gap_telemetry() {
    use lore::crypto::{save_signing_keypair, sign_lore_file};
    use lore::mcp::handle_mcp_request;

    let tmp = make_temp_dir("full_platform");
    let repo = tmp.join("nexus");
    let res_dir = tmp.join("resources");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(&res_dir).unwrap();

    fs::write(
        repo.join("README.md"),
        "# NexusCore\nNexusCore is a distributed job scheduler.\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/scheduler.rs"),
        "pub trait JobRunner { fn run(&self); }\npub struct CronService;\nimpl JobRunner for CronService {\n    fn run(&self) {}\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/api_controller.rs"),
        "pub fn dispatch_cron(svc: &CronService) {\n    svc.run();\n}\n",
    )
    .unwrap();

    let lore_file = res_dir.join("nexus.lore");
    let mut opts = PackBuildOptions::minimal(repo, lore_file.clone());
    opts.slug = Some("nexus".to_string());
    compile_pack(&opts).unwrap();

    // 1. Hybrid ML-DSA-65 + Ed25519 signing & verification
    let sign_sec = tmp.join("pub.signkey");
    let sign_pub = tmp.join("pub.signkey.pub");
    let (sk, pk) = save_signing_keypair(&sign_sec, &sign_pub).unwrap();

    // Requiring signature on unsigned pack must fail
    let require_creds = DecryptCredentials {
        identity: None,
        passphrase: None,
        verify_key: Some(pk.clone()),
        require_signed: true,
    };
    assert!(LorePack::open_with_credentials(&lore_file, &require_creds).is_err());

    // Sign the pack, then verify it loads cleanly
    sign_lore_file(&lore_file, &sk).unwrap();
    let verified_pack = LorePack::open_with_credentials(&lore_file, &require_creds).unwrap();
    assert!(verified_pack.signed);
    assert_eq!(verified_pack.signature_verified, Some(true));

    // 2. Pure-Rust Call-Graph & Type Hierarchy Fact Cards
    let cg_hits = verified_pack.search("Which files call CronService?", 3);
    assert!(!cg_hits.is_empty());
    assert!(cg_hits
        .iter()
        .any(|h| h.kind == "fact-card" && h.text.contains("api_controller.rs")));

    let impl_hits = verified_pack.search("What implements JobRunner?", 3);
    assert!(!impl_hits.is_empty());
    assert!(impl_hits[0].text.contains("CronService"));

    // 3. MCP JSON-RPC tool calls (`initialize`, `tools/list`, `tools/call` -> `ask_pack`)
    let reg = Arc::new(PackRegistry::new_with_credentials(res_dir, None, require_creds).unwrap());
    let llm = CpuLlmClient::new("http://127.0.0.1:9".to_string(), "none".to_string(), 0.5).unwrap();
    let engine = Arc::new(RagEngine::new(
        Arc::clone(&reg),
        llm,
        RagMode::Extractive,
        String::new(),
        false,
    ));

    let init = handle_mcp_request(&engine, "initialize", &serde_json::json!({})).unwrap();
    assert_eq!(init["serverInfo"]["name"], "lore");

    let tools = handle_mcp_request(&engine, "tools/list", &serde_json::json!({})).unwrap();
    assert!(tools["tools"].as_array().unwrap().len() >= 4);

    let mcp_ask = handle_mcp_request(
        &engine,
        "tools/call",
        &serde_json::json!({
            "name": "ask_pack",
            "arguments": { "pack": "nexus", "question": "What implements JobRunner?" }
        }),
    )
    .unwrap();
    assert!(mcp_ask["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("CronService"));

    // 4. `/ui` inspector and `/v1/gaps` telemetry
    let api_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = api_listener.local_addr().unwrap().port();
    let eng_srv = Arc::clone(&engine);
    thread::spawn(move || serve_listener(api_listener, eng_srv));

    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(5)).build();
    let base = format!("http://127.0.0.1:{}", port);

    let ui_html = agent.get(&format!("{}/ui", base)).call().unwrap().into_string().unwrap();
    assert!(ui_html.contains("Lore Inspector"));

    // Trigger an abstention and verify `/v1/gaps` records it
    let _ = engine.answer("nexus", "Does NexusCore support COBOL punch cards?");
    let gaps: serde_json::Value = agent.get(&format!("{}/v1/gaps", base)).call().unwrap().into_json().unwrap();
    assert_eq!(gaps["metrics"]["abstentions"], 1);
    assert!(gaps["top_unanswered"][0]["question"]
        .as_str()
        .unwrap()
        .contains("COBOL"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn workspace_manifest_gap_promotion_and_license_stripping() {
    use lore::format::DepthTier;
    use lore::llm::{CpuLlmClient, RagMode};
    use lore::pack::{compile_pack, PackBuildOptions};
    use lore::policy::parse_workspace_manifest;
    use lore::registry::PackRegistry;
    use lore::search::LorePack;
    use lore::server::{serve_listener, RagEngine};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    // 1. Parse lore.workspace.toml
    let manifest_raw = r#"
resources = "custom_resources"

[[pack]]
source = "https://github.com/grimmdev/Lore"
name = "lore"
title = "Lore FAQ"
depth = "source"
github_issues = "closed"
github_releases = true
max_issues = 25

[[pack]]
source = "../private-api"
name = "private-faq"
depth = "surface"
docs = ["extra.md", "api.json"]
"#;
    let manifest = parse_workspace_manifest(manifest_raw).unwrap();
    assert_eq!(manifest.resources, "custom_resources");
    assert_eq!(manifest.packs.len(), 2);
    assert_eq!(manifest.packs[0].depth, Some(DepthTier::Source));
    assert_eq!(manifest.packs[0].github_releases, Some(true));
    assert_eq!(manifest.packs[0].max_issues, Some(25));
    assert_eq!(manifest.packs[1].depth, Some(DepthTier::Surface));
    assert_eq!(manifest.packs[1].docs, vec!["extra.md", "api.json"]);

    // 2. License header stripping & malformed PDF resilience at --depth source
    let tmp = make_temp_dir("gap_promote");
    let repo = tmp.join("repo");
    let res = tmp.join("resources");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(&res).unwrap();

    fs::write(
        repo.join("src/engine.rs"),
        "// Copyright (c) 2026 Example Corp\n// SPDX-License-Identifier: MIT\n// Licensed under the MIT License.\n\npub fn compute_checksum(input: &[u8]) -> u32 {\n    input.iter().map(|b| *b as u32).sum()\n}\n",
    )
    .unwrap();
    fs::write(repo.join("broken.pdf"), b"not a valid pdf").unwrap();

    let lore_file = res.join("demo.lore");
    let mut opts = PackBuildOptions::minimal(repo.clone(), lore_file.clone());
    opts.slug = Some("demo".to_string());
    opts.depth = Some(DepthTier::Source);
    compile_pack(&opts).unwrap();

    let pack = LorePack::open(&lore_file).unwrap();
    let hits = pack.search("compute_checksum", 3);
    assert!(!hits.is_empty());
    assert!(hits[0].text.contains("compute_checksum"));
    assert!(!hits[0].text.contains("SPDX-License-Identifier"));

    // 3. Gap-to-FAQ promotion via POST /v1/gaps/promote
    let reg = Arc::new(PackRegistry::new(res.clone(), None).unwrap());
    let llm = CpuLlmClient::new("http://127.0.0.1:9".to_string(), "none".to_string(), 0.5).unwrap();
    let engine = Arc::new(RagEngine::new(
        Arc::clone(&reg),
        llm,
        RagMode::Extractive,
        String::new(),
        false,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let eng_srv = Arc::clone(&engine);
    thread::spawn(move || serve_listener(listener, eng_srv));

    let before = engine.answer("demo", "How do I reset the hardware watchdog?").unwrap();
    assert!(before.abstained);

    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(5)).build();
    let base = format!("http://127.0.0.1:{}", port);
    let promo_resp: serde_json::Value = agent
        .post(&format!("{}/v1/gaps/promote", base))
        .send_json(serde_json::json!({
            "pack": "demo",
            "question": "How do I reset the hardware watchdog?",
            "answer": "Hold the RESET pin low for 3 seconds or call watchdog_reset()."
        }))
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(promo_resp["ok"], true);

    let after = engine.answer("demo", "How do I reset the hardware watchdog?").unwrap();
    assert!(!after.abstained);
    assert_eq!(after.strategy, "promoted-faq");
    assert!(after.content.contains("watchdog_reset()"));
    assert!(res.join(".promoted-faqs.json").exists());

    let _ = fs::remove_dir_all(&tmp);
}


