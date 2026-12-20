use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};
use tungstenite::{connect, Message};

use crate::server::RagEngine;

/// Runs a Discord Gateway WebSocket bot that replies to `@mention` or `<prefix>ask <question>`.
pub fn run_discord_bot(
    engine: Arc<RagEngine>,
    token: &str,
    prefix: &str,
    default_pack: &str,
) -> Result<(), String> {
    if token.trim().is_empty() {
        return Err("Discord bot token cannot be empty (--discord-token / DISCORD_BOT_TOKEN)".to_string());
    }
    let gateway_url = "wss://gateway.discord.gg/?v=10&encoding=json";
    eprintln!("Connecting Lore Discord bot to Gateway (prefix='{}', pack='{}')...", prefix, default_pack);

    let (mut socket, _) = connect(gateway_url)
        .map_err(|e| format!("Failed connecting to Discord Gateway: {}", e))?;

    // Expect Hello (opcode 10)
    let hello_msg = socket
        .read()
        .map_err(|e| format!("Discord Gateway read error: {}", e))?;
    let hello_val: Value = serde_json::from_str(hello_msg.to_text().unwrap_or("{}"))
        .map_err(|e| format!("Invalid Discord Hello payload: {}", e))?;
    let heartbeat_ms = hello_val["d"]["heartbeat_interval"].as_u64().unwrap_or(41250);

    // Send Identify (opcode 2) with GUILDS (1<<0) | GUILD_MESSAGES (1<<9) | DIRECT_MESSAGES (1<<12) | MESSAGE_CONTENT (1<<15)
    let intents = (1 << 0) | (1 << 9) | (1 << 12) | (1 << 15);
    let identify = json!({
        "op": 2,
        "d": {
            "token": token.trim(),
            "intents": intents,
            "properties": {
                "os": std::env::consts::OS,
                "browser": "lore-bot",
                "device": "lore-bot"
            }
        }
    });
    socket
        .send(Message::Text(identify.to_string().into()))
        .map_err(|e| format!("Failed sending Discord Identify: {}", e))?;

    let seq = Arc::new(AtomicI64::new(-1));
    let running = Arc::new(AtomicBool::new(true));
    let mut bot_user_id = String::new();
    let mut last_hb = std::time::Instant::now();

    while running.load(Ordering::Acquire) {
        if last_hb.elapsed() >= Duration::from_millis(heartbeat_ms) {
            let s = seq.load(Ordering::Relaxed);
            let d = if s >= 0 { json!(s) } else { Value::Null };
            let hb = json!({ "op": 1, "d": d });
            let _ = socket.send(Message::Text(hb.to_string().into()));
            last_hb = std::time::Instant::now();
        }

        let msg = match socket.read() {
            Ok(m) => m,
            Err(e) => return Err(format!("Discord Gateway connection closed: {}", e)),
        };

        let Message::Text(txt) = msg else {
            continue;
        };
        let Ok(payload) = serde_json::from_str::<Value>(&txt) else {
            continue;
        };
        if let Some(s) = payload["s"].as_i64() {
            seq.store(s, Ordering::Relaxed);
        }

        let op = payload["op"].as_u64().unwrap_or(0);
        if op == 1 {
            let s = seq.load(Ordering::Relaxed);
            let d = if s >= 0 { json!(s) } else { Value::Null };
            let _ = socket.send(Message::Text(json!({ "op": 1, "d": d }).to_string().into()));
            continue;
        }

        let t = payload["t"].as_str().unwrap_or("");
        if t == "READY" {
            bot_user_id = payload["d"]["user"]["id"].as_str().unwrap_or("").to_string();
            eprintln!("Discord bot logged in as user ID {}", bot_user_id);
        } else if t == "MESSAGE_CREATE" {
            let d = &payload["d"];
            if d["author"]["bot"].as_bool().unwrap_or(false) {
                continue;
            }
            let content = d["content"].as_str().unwrap_or("").trim();
            let channel_id = d["channel_id"].as_str().unwrap_or("");
            let msg_id = d["id"].as_str().unwrap_or("");
            if content.is_empty() || channel_id.is_empty() {
                continue;
            }

            let question_opt = extract_bot_question(content, prefix, &bot_user_id);
            if let Some(question) = question_opt {
                let eng = Arc::clone(&engine);
                let tok = token.trim().to_string();
                let ch = channel_id.to_string();
                let mid = msg_id.to_string();
                let pack = default_pack.to_string();
                thread::spawn(move || {
                    if let Ok(ans) = eng.answer(&pack, &question) {
                        let reply = truncate_discord_msg(&ans.content, 1950);
                        let _ = post_discord_reply(&tok, &ch, &mid, &reply);
                    }
                });
            }
        }
    }
    Ok(())
}

fn extract_bot_question(content: &str, prefix: &str, bot_user_id: &str) -> Option<String> {
    let trimmed = content.trim();
    let ask_cmd = format!("{}ask ", prefix);
    if let Some(rest) = trimmed.strip_prefix(&ask_cmd) {
        let q = rest.trim();
        if !q.is_empty() {
            return Some(q.to_string());
        }
    }
    if !bot_user_id.is_empty() {
        for mention in [format!("<@{}>", bot_user_id), format!("<@!{}>", bot_user_id)] {
            if let Some(rest) = trimmed.strip_prefix(&mention) {
                let q = rest.trim();
                if !q.is_empty() {
                    return Some(q.to_string());
                }
            }
        }
    }
    None
}

fn post_discord_reply(token: &str, channel_id: &str, reply_to_id: &str, content: &str) -> Result<(), String> {
    let url = format!("https://discord.com/api/v10/channels/{}/messages", channel_id);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(10))
        .build();
    let body = json!({
        "content": content,
        "message_reference": { "message_id": reply_to_id }
    });
    agent
        .post(&url)
        .set("Authorization", &format!("Bot {}", token))
        .set("Content-Type", "application/json")
        .send_bytes(&serde_json::to_vec(&body).unwrap())
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn truncate_discord_msg(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Runs a generic/Slack/Mattermost webhook bot HTTP listener (`POST /webhook`).
pub fn run_webhook_bot(
    engine: Arc<RagEngine>,
    bind_addr: &str,
    default_pack: &str,
) -> Result<(), String> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("Failed binding webhook bot on '{}': {}", bind_addr, e))?;
    let local = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| bind_addr.to_string());
    println!(
        "Lore Webhook Bot listening on http://{}/webhook (pack='{}')",
        local, default_pack
    );

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        let eng = Arc::clone(&engine);
        let pack = default_pack.to_string();
        thread::spawn(move || {
            handle_webhook_conn(&mut stream, &eng, &pack);
        });
    }
    Ok(())
}

fn handle_webhook_conn(stream: &mut TcpStream, engine: &RagEngine, default_pack: &str) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let mut content_len = 0usize;
    let mut is_form = false;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let t = line.trim();
        if t.is_empty() {
            break;
        }
        let lower = t.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_len = v.trim().parse().unwrap_or(0);
        } else if lower.starts_with("content-type:") && lower.contains("application/x-www-form-urlencoded") {
            is_form = true;
        }
    }
    if content_len == 0 || content_len > 32_768 {
        write_webhook_json(stream, 400, &json!({ "error": "Invalid Content-Length" }));
        return;
    }
    let mut buf = vec![0u8; content_len];
    if reader.read_exact(&mut buf).is_err() {
        return;
    }
    let raw_str = String::from_utf8_lossy(&buf);

    let (question, pack) = if is_form {
        let q = extract_form_field(&raw_str, "text").unwrap_or_default();
        (q, default_pack.to_string())
    } else if let Ok(v) = serde_json::from_str::<Value>(&raw_str) {
        let q = v["question"]
            .as_str()
            .or_else(|| v["text"].as_str())
            .or_else(|| v["content"].as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let p = v["pack"]
            .as_str()
            .or_else(|| v["model"].as_str())
            .unwrap_or(default_pack)
            .to_string();
        (q, p)
    } else {
        (String::new(), default_pack.to_string())
    };

    if question.is_empty() {
        write_webhook_json(stream, 400, &json!({ "error": "Missing question/text" }));
        return;
    }
    match engine.answer(&pack, &question) {
        Ok(ans) => write_webhook_json(
            stream,
            200,
            &json!({
                "response_type": "in_channel",
                "text": ans.content,
                "pack": ans.pack,
                "abstained": ans.abstained,
                "strategy": ans.strategy,
                "sources": ans.sources
            }),
        ),
        Err(e) => write_webhook_json(stream, 404, &json!({ "error": e })),
    }
}

fn extract_form_field(body: &str, key: &str) -> Option<String> {
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode_plus(v));
            }
        }
    }
    None
}

fn percent_decode_plus(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn write_webhook_json(stream: &mut TcpStream, status: u16, data: &Value) {
    let body = serde_json::to_vec(data).unwrap_or_default();
    let _ = write!(
        stream,
        "HTTP/1.1 {} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        body.len()
    );
    let _ = stream.write_all(&body);
    let _ = stream.flush();
}
