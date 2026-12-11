//! Minimal Ollama HTTP client (stdlib TCP + serde_json, no new deps) and
//! cleanup-candidate logic. Local-first: talks to 127.0.0.1:11434 by
//! default (override with OLLAMA_HOST or a host:port string).
//!
//! Safety model: deletion goes through the server's `DELETE /api/delete`,
//! which removes the manifest and only the blobs no other model uses.
//! FileMap never deletes `~/.ollama/models/blobs/sha256-*` files itself.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct ModelInfo {
    pub name: String,
    pub size: u64,
    pub modified_at: Option<SystemTime>,
    pub digest_short: String,
}

pub struct OllamaClient {
    host: String,
    port: u16,
}

pub fn default_base() -> String {
    std::env::var("OLLAMA_HOST")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:11434".into())
}

impl OllamaClient {
    pub fn new(base: &str) -> Result<Self, String> {
        let b = base.trim().trim_end_matches('/');
        let b = b.strip_prefix("http://").or_else(|| b.strip_prefix("https://")).unwrap_or(b);
        let (host, port) = match b.rsplit_once(':') {
            Some((h, p)) if !h.contains('/') => {
                let port: u16 = p.parse().map_err(|_| format!("bad port in {base:?}"))?;
                (h.to_string(), port)
            }
            _ => (b.split('/').next().unwrap_or("127.0.0.1").to_string(), 11434),
        };
        if host.is_empty() {
            return Err(format!("bad Ollama address {base:?}"));
        }
        Ok(Self { host, port })
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
        read_timeout: Duration,
    ) -> Result<serde_json::Value, String> {
        let addr = format!("{}:{}", self.host, self.port);
        let mut stream = TcpStream::connect(&addr)
            .map_err(|e| format!("connect to Ollama at {addr} failed: {e} — is `ollama serve` running?"))?;
        let _ = stream.set_read_timeout(Some(read_timeout));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let body_str = body.map(|b| b.to_string()).unwrap_or_default();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAccept: application/json\r\n"
        );
        if body.is_some() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_str.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(&body_str);
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("send to Ollama: {e}"))?;
        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .map_err(|e| format!("read from Ollama: {e}"))?;
        let (status, text) = parse_http_response(&raw)?;
        if !(200..300).contains(&status) {
            return Err(format!("Ollama returned HTTP {status}: {}", truncate(&text, 300)));
        }
        if text.trim().is_empty() {
            return Ok(serde_json::json!({}));
        }
        serde_json::from_str(&text).map_err(|e| format!("bad JSON from Ollama: {e}"))
    }

    pub fn version(&self) -> Result<String, String> {
        let v = self.request("GET", "/api/version", None, Duration::from_secs(10))?;
        Ok(v.get("version")
            .and_then(|x| x.as_str())
            .unwrap_or("?")
            .to_string())
    }

    pub fn list_models(&self) -> Result<Vec<ModelInfo>, String> {
        let v = self.request("GET", "/api/tags", None, Duration::from_secs(15))?;
        parse_tags(&v)
    }

    /// Ask one model. `messages` are {"role":..,"content":..} objects.
    pub fn chat(
        &self,
        model: &str,
        messages: &[serde_json::Value],
    ) -> Result<String, String> {
        if model.trim().is_empty() {
            return Err("no chat model selected".into());
        }
        let body = serde_json::json!({
            "model": model,
            "messages": messages,
            "stream": false,
            "options": {"temperature": 0.2}
        });
        let v = self.request("POST", "/api/chat", Some(&body), Duration::from_secs(300))?;
        v.get("message")
            .and_then(|m| m.get("content"))
            .and_then(|c| c.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "Ollama chat response had no message.content".into())
    }

    /// Remove a model through the server (safe blob handling server-side).
    /// Caller must confirm with the user first; name must match a model
    /// from a fresh `list_models` (enforced by `delete_known_model`).
    pub fn delete_model(&self, name: &str) -> Result<(), String> {
        let body = serde_json::json!({"name": name});
        self.request("DELETE", "/api/delete", Some(&body), Duration::from_secs(60))?;
        Ok(())
    }

    pub fn delete_known_model(&self, name: &str, known: &[ModelInfo]) -> Result<(), String> {
        if name.trim().is_empty() || name.contains("..") {
            return Err(format!("refusing suspicious model name {name:?}"));
        }
        if !known.iter().any(|m| m.name == name) {
            return Err(format!("“{name}” is not in the current Ollama model list — refusing"));
        }
        self.delete_model(name)
    }
}

/// Choose a sensible default *chat* model: strong general/coding chat
/// families first, embedding-only and cloud-only models last (embeddings
/// make terrible advisors, cloud models may need an account). Largest
/// wins ties within a tier. Returns None only for an empty list.
pub fn pick_chat_model(models: &[ModelInfo]) -> Option<String> {
    fn score(m: &ModelInfo) -> (i64, u64) {
        let n = m.name.to_lowercase();
        let mut s: i64 = 10;
        for (needle, pts) in [
            ("qwen3-coder", 100),
            ("deepseek", 65),
            ("kimi", 65),
            ("llama3.1", 70),
            ("llama3", 65),
            ("qwen3", 80),
            ("qwen2.5", 60),
            ("mistral", 60),
            ("glm", 55),
            ("phi4", 50),
            ("phi3", 45),
            ("gemma", 40),
        ] {
            if n.contains(needle) {
                s = s.max(pts);
            }
        }
        if n.contains("embed") {
            s -= 200;
        }
        if n.contains(":cloud") {
            s -= 60;
        }
        (s, m.size.min(64 * 1024 * 1024 * 1024))
    }
    models.iter().max_by_key(|m| score(m)).map(|m| m.name.clone())
}

pub fn parse_tags(v: &serde_json::Value) -> Result<Vec<ModelInfo>, String> {
    let arr = v
        .get("models")
        .and_then(|m| m.as_array())
        .ok_or("Ollama /api/tags response has no models array")?;
    let mut out: Vec<ModelInfo> = arr
        .iter()
        .map(|m| {
            let digest = m.get("digest").and_then(|d| d.as_str()).unwrap_or("");
            ModelInfo {
                name: m.get("name").and_then(|n| n.as_str()).unwrap_or("?").to_string(),
                size: m.get("size").and_then(|s| s.as_u64()).unwrap_or(0),
                modified_at: m
                    .get("modified_at")
                    .and_then(|t| t.as_str())
                    .and_then(parse_rfc3339),
                digest_short: digest.chars().take(12).collect(),
            }
        })
        .filter(|m| m.name != "?")
        .collect();
    out.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

/// Minimal RFC3339 ("2026-01-02T03:04:05.123456789Z" / "+07:00") → SystemTime.
pub fn parse_rfc3339(s: &str) -> Option<SystemTime> {
    let bytes = s.as_bytes();
    if bytes.len() < 19 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let num = |a: usize, b: usize| s.get(a..b)?.parse::<i64>().ok();
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, sec) = if bytes.get(10) == Some(&b'T') || bytes.get(10) == Some(&b' ') {
        (num(11, 13)?, num(14, 16)?, num(17, 19)?)
    } else {
        return None;
    };
    let days = days_from_civil(y, mo as u32, d as u32);
    let mut epoch = days * 86_400 + h * 3600 + mi * 60 + sec;
    // Trailing Z or ±HH:MM offset.
    let tail = &s[19..];
    if let Some(rest) = tail.strip_prefix('+').or_else(|| tail.strip_prefix('-')) {
        let sign: i64 = if tail.starts_with('+') { 1 } else { -1 };
        let parts: Vec<&str> = rest.trim_start_matches('.').split(':').collect();
        // Fractional seconds are before the offset; strip them in first part.
        let first = parts.first()?.split('.').next()?;
        let oh: i64 = first.parse().ok()?;
        let om: i64 = parts.get(1).and_then(|x| x.split('.').next()?.parse().ok()).unwrap_or(0);
        epoch -= sign * (oh * 3600 + om * 60);
    }
    if epoch < 0 {
        return None;
    }
    Some(UNIX_EPOCH + Duration::from_secs(epoch as u64))
}

/// Days since epoch for a civil date (inverse of model::fmt_epoch).
fn days_from_civil(y_in: i64, m: u32, d: u32) -> i64 {
    let mut y = y_in;
    if m <= 2 {
        y -= 1;
    }
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn age_days(now: SystemTime, m: Option<SystemTime>) -> Option<i64> {
    let m = m?;
    match now.duration_since(m) {
        Ok(d) => Some((d.as_secs() / 86_400) as i64),
        Err(_) => Some(0),
    }
}

/// Models at least `min_age_days` old and at least `min_size` bytes,
/// largest first — the bulk-cleanup shortlist.
pub fn cleanup_candidates<'a>(
    models: &'a [ModelInfo],
    now: SystemTime,
    min_age_days: i64,
    min_size: u64,
) -> Vec<&'a ModelInfo> {
    let mut v: Vec<&ModelInfo> = models
        .iter()
        .filter(|m| {
            m.size >= min_size
                && age_days(now, m.modified_at).map(|d| d >= min_age_days).unwrap_or(false)
        })
        .collect();
    v.sort_by(|a, b| b.size.cmp(&a.size));
    v
}

/// Local blob-store size on disk (informational; deletion is the server's job).
pub fn ollama_store_bytes() -> u64 {
    let blobs = PathBuf::from(std::env::var("HOME").unwrap_or_default())
        .join(".ollama/models/blobs");
    let mut total = 0u64;
    if let Ok(rd) = std::fs::read_dir(&blobs) {
        for e in rd.flatten() {
            if let Ok(md) = e.metadata() {
                total = total.saturating_add(md.len());
            }
        }
    }
    total
}

/// Parse a raw HTTP/1.1 response (content-length or chunked) → (status, body).
pub fn parse_http_response(raw: &[u8]) -> Result<(u16, String), String> {
    let text = String::from_utf8_lossy(raw);
    let Some(split) = text.find("\r\n\r\n") else {
        return Err("malformed HTTP response (no header terminator)".into());
    };
    let head = &text[..split];
    let mut body = &text[split + 4..];
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad HTTP status line: {status_line:?}"))?;
    let chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    if chunked {
        let mut decoded = String::new();
        loop {
            let Some(nl) = body.find("\r\n") else { break };
            let size_str = body[..nl].trim();
            let Ok(size) = usize::from_str_radix(size_str, 16) else { break };
            if size == 0 {
                break;
            }
            let start = nl + 2;
            let end = (start + size).min(body.len());
            decoded.push_str(&body[start..end]);
            if end + 2 <= body.len() {
                body = &body[end + 2..];
            } else {
                break;
            }
        }
        Ok((status, decoded))
    } else {
        Ok((status, body.to_string()))
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tags_and_sorts_by_size() {
        let v = serde_json::json!({"models":[
            {"name":"small:1b","modified_at":"2026-01-01T00:00:00Z","size":100,"digest":"aaaa1111111111"},
            {"name":"big:30b","modified_at":"2025-06-15T12:30:00.5Z","size":999,"digest":"bbbb2222222222"}
        ]});
        let ms = parse_tags(&v).unwrap();
        assert_eq!(ms[0].name, "big:30b");
        assert_eq!(ms[0].digest_short, "bbbb22222222");
        assert_eq!(ms[1].modified_at.unwrap(), UNIX_EPOCH + Duration::from_secs(1_767_225_600));
    }

    #[test]
    fn rfc3339_offsets_and_fractions() {
        // 1970-01-01T01:00:00+01:00 == epoch 0
        assert_eq!(parse_rfc3339("1970-01-01T01:00:00+01:00"), Some(UNIX_EPOCH));
        assert_eq!(parse_rfc3339("1970-01-01T00:00:01.999Z"), Some(UNIX_EPOCH + Duration::from_secs(1)));
        assert_eq!(parse_rfc3339("not-a-date"), None);
        assert_eq!(parse_rfc3339("2023-11-14T22:13:20Z"), Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000)));
    }

    #[test]
    fn http_content_length_and_chunked() {
        let cl = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(parse_http_response(cl).unwrap(), (200, "hello".into()));
        let ch = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(ch).unwrap(), (200, "hello world".into()));
        assert!(parse_http_response(b"garbage").is_err());
    }

    #[test]
    fn cleanup_shortlist_filters_age_and_size() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mk = |name: &str, size: u64, age: i64| ModelInfo {
            name: name.into(),
            size,
            modified_at: Some(now - Duration::from_secs((age as u64) * 86_400)),
            digest_short: String::new(),
        };
        let ms = vec![mk("old-big", 1_000, 400), mk("old-small", 10, 400), mk("new-big", 5_000, 2)];
        let got = cleanup_candidates(&ms, now, 180, 100);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].name, "old-big");
    }

    #[test]
    fn delete_refuses_unknown_names() {
        let c = OllamaClient::new("http://127.0.0.1:11434").unwrap();
        let known = vec![ModelInfo {
            name: "qwen3:8b".into(),
            size: 1,
            modified_at: None,
            digest_short: String::new(),
        }];
        assert!(c.delete_known_model("evil/../x", &known).is_err());
        assert!(c.delete_known_model("llama3:latest", &known).is_err());
    }

    #[test]
    fn picks_chat_model_over_embedding_and_cloud() {
        let mk = |name: &str, size: u64| ModelInfo {
            name: name.into(),
            size,
            modified_at: None,
            digest_short: String::new(),
        };
        let ms = vec![
            mk("qwen3-embedding:0.6b", 639_000_000),
            mk("glm-5.2:cloud", 0),
            mk("tinyllama:latest", 637_000_000),
            mk("qwen3-coder:30b", 18_000_000_000),
        ];
        assert_eq!(pick_chat_model(&ms).unwrap(), "qwen3-coder:30b");
        let only_embed = vec![mk("nomic-embed-text:latest", 274_000_000)];
        assert_eq!(pick_chat_model(&only_embed).unwrap(), "nomic-embed-text:latest");
        assert_eq!(pick_chat_model(&[]), None);
        let llama_vs_tiny = vec![mk("tinyllama:latest", 637_000_000), mk("llama3:latest", 4_700_000_000)];
        assert_eq!(pick_chat_model(&llama_vs_tiny).unwrap(), "llama3:latest");
    }

    #[test]
    fn client_parses_address_forms() {
        let c = OllamaClient::new("127.0.0.1:11434").unwrap();
        assert_eq!((c.host.as_str(), c.port), ("127.0.0.1", 11434));
        let c = OllamaClient::new("http://localhost:9999/").unwrap();
        assert_eq!((c.host.as_str(), c.port), ("localhost", 9999));
    }
}
