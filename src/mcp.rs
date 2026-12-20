use std::io::{self, BufRead, Write};
use std::sync::Arc;

use serde_json::{json, Value};

use crate::server::RagEngine;

/// Runs a Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
/// Compatible with Claude Desktop, Cursor, VS Code, Antigravity, and other MCP hosts.
pub fn run_mcp_stdio(engine: Arc<RagEngine>) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    eprintln!(
        "Lore MCP server ready on stdio ({} pack(s) loaded)",
        engine.registry.list_summaries().len()
    );

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => return Err(format!("MCP stdin read error: {}", e)),
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {}", e) }
                });
                let _ = writeln!(out, "{}", err_resp);
                let _ = out.flush();
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no `id` and must not receive a JSON-RPC response
        if id.is_none() || method.starts_with("notifications/") {
            continue;
        }

        let resp_val = handle_mcp_request(&engine, method, &params);
        let envelope = match resp_val {
            Ok(result) => json!({
                "jsonrpc": "2.0",
                "id": id.unwrap(),
                "result": result
            }),
            Err((code, msg)) => json!({
                "jsonrpc": "2.0",
                "id": id.unwrap(),
                "error": { "code": code, "message": msg }
            }),
        };

        writeln!(out, "{}", envelope).map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn handle_mcp_request(
    engine: &RagEngine,
    method: &str,
    params: &Value,
) -> Result<Value, (i32, String)> {
    match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {
                "tools": { "listChanged": false },
                "resources": { "listChanged": false }
            },
            "serverInfo": {
                "name": "lore",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
            "tools": [
                {
                    "name": "list_packs",
                    "description": "List all .lore knowledge packs currently loaded from resources/ with their depth tier, encryption/signature status, and statistics.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {},
                        "additionalProperties": false
                    }
                },
                {
                    "name": "search_pack",
                    "description": "Search a .lore knowledge pack (or 'auto' across all packs) using BM25F + Fact Cards and return ranked excerpts with citations.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "question": { "type": "string", "description": "Natural language question or technical query" },
                            "pack": { "type": "string", "description": "Pack slug (from list_packs) or 'auto'", "default": "auto" },
                            "limit": { "type": "integer", "description": "Max hits to return (1-15)", "default": 6 }
                        },
                        "required": ["question"]
                    }
                },
                {
                    "name": "ask_pack",
                    "description": "Ask a project FAQ question and receive a grounded, policy-checked answer with citations or explicit abstention.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "question": { "type": "string", "description": "Question to answer" },
                            "pack": { "type": "string", "description": "Pack slug or 'auto'", "default": "auto" }
                        },
                        "required": ["question"]
                    }
                },
                {
                    "name": "inspect_pack",
                    "description": "Inspect a pack's overview, supported languages, depth tier, and steering profile.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "pack": { "type": "string", "description": "Pack slug" }
                        },
                        "required": ["pack"]
                    }
                }
            ]
        })),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(|n| n.as_str())
                .ok_or((-32602, "Missing tool name".to_string()))?;
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

            match name {
                "list_packs" => {
                    let list = engine.registry.list_summaries();
                    Ok(mcp_text_result(&serde_json::to_string_pretty(&list).unwrap()))
                }
                "search_pack" => {
                    let q = args
                        .get("question")
                        .and_then(|v| v.as_str())
                        .ok_or((-32602, "Missing 'question'".to_string()))?;
                    let pack = args.get("pack").and_then(|v| v.as_str()).unwrap_or("auto");
                    let limit = args
                        .get("limit")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(6)
                        .clamp(1, 15) as usize;
                    let resolved = engine
                        .registry
                        .search(pack, q, None, limit)
                        .ok_or((-32602, format!("Pack '{}' not found", pack)))?;
                    Ok(mcp_text_result(
                        &serde_json::to_string_pretty(&resolved.hits).unwrap(),
                    ))
                }
                "ask_pack" => {
                    let q = args
                        .get("question")
                        .and_then(|v| v.as_str())
                        .ok_or((-32602, "Missing 'question'".to_string()))?;
                    let pack = args.get("pack").and_then(|v| v.as_str()).unwrap_or("auto");
                    let ans = engine
                        .answer(pack, q)
                        .map_err(|e| (-32603, e))?;
                    Ok(mcp_text_result(
                        &serde_json::to_string_pretty(&ans).unwrap(),
                    ))
                }
                "inspect_pack" => {
                    let slug = args
                        .get("pack")
                        .and_then(|v| v.as_str())
                        .ok_or((-32602, "Missing 'pack'".to_string()))?;
                    let p = engine
                        .registry
                        .get_pack(slug)
                        .ok_or((-32602, format!("Pack '{}' not found", slug)))?;
                    Ok(mcp_text_result(
                        &serde_json::to_string_pretty(p.manifest()).unwrap(),
                    ))
                }
                other => Err((-32601, format!("Unknown tool '{}'", other))),
            }
        }
        "resources/list" => {
            let items: Vec<Value> = engine
                .registry
                .list_summaries()
                .into_iter()
                .map(|p| {
                    json!({
                        "uri": format!("lore://{}", p.slug),
                        "name": p.title,
                        "description": p.description,
                        "mimeType": "application/json"
                    })
                })
                .collect();
            Ok(json!({ "resources": items }))
        }
        "resources/read" => {
            let uri = params
                .get("uri")
                .and_then(|u| u.as_str())
                .ok_or((-32602, "Missing resource uri".to_string()))?;
            let slug = uri.strip_prefix("lore://").unwrap_or(uri);
            let p = engine
                .registry
                .get_pack(slug)
                .ok_or((-32602, format!("Pack '{}' not found", slug)))?;
            Ok(json!({
                "contents": [{
                    "uri": format!("lore://{}", slug),
                    "mimeType": "application/json",
                    "text": serde_json::to_string_pretty(p.manifest()).unwrap()
                }]
            }))
        }
        other => Err((-32601, format!("Method '{}' not found", other))),
    }
}

fn mcp_text_result(text: &str) -> Value {
    json!({
        "content": [{
            "type": "text",
            "text": text
        }]
    })
}
