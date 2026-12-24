//! Host-side mock PS5 log MCP server powered by `ps5-mcp-core` + `ps5-log-core`
//! for validating compatibility with the official MCP Python SDK `streamable_http_client`.

use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::Instant;

use ps5_log_core::{
    contains_ascii_ci, LogLevel, LogRing, MCP_INSTRUCTIONS, MCP_TOOLS_JSON, VERSION,
};
use ps5_mcp_core::auth::{AuthGuard, AuthOutcome};
use ps5_mcp_core::http::{
    parse_content_length_header, parse_http_request_line, parse_pin_header, send_auth_failure,
    send_cors_preflight, send_http_response, send_pin_required, HttpMethod, HttpWriter,
};
use ps5_mcp_core::json::{json_get_i64, json_get_str, unescape_json_str};
use ps5_mcp_core::mcp::{handle_mcp_http, send_tool_text, McpServerInfo, McpToolHandler};

struct MockLogHandler {
    ring: LogRing,
    start: Instant,
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

impl McpToolHandler for MockLogHandler {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "ps5-logd",
            version: VERSION,
            instructions: MCP_INSTRUCTIONS,
            tools_json: MCP_TOOLS_JSON,
        }
    }

    fn call_tool<W: HttpWriter>(
        &mut self,
        name: &str,
        arguments_json: &str,
        id_raw: &str,
        writer: &mut W,
    ) {
        let mut dec = [0u8; 256];
        match name {
            "ps5_log_status" => {
                let resp = format!(
                    r#"{{"ok":true,"name":"ps5-logd","version":"{VERSION}","fw":"FW13.60","klog_available":true,"buffered":{}, "total_ingested":{},"oldest_seq":{},"latest_seq":{},"error_count":{},"warn_count":{}}}"#,
                    self.ring.len(),
                    self.ring.total_ingested(),
                    self.ring.oldest_seq(),
                    self.ring.latest_seq(),
                    self.ring.error_count(),
                    self.ring.warn_count()
                );
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_log_tail" => {
                let limit = json_get_i64(arguments_json, "limit").unwrap_or(40).clamp(1, 128) as usize;
                let since_seq = json_get_i64(arguments_json, "since_seq").unwrap_or(0).max(0) as u64;
                let raw_filter = json_get_str(arguments_json, "filter").unwrap_or("");
                let filter = unescape_json_str(raw_filter, &mut dec).to_string();
                let lvl_str = json_get_str(arguments_json, "level").unwrap_or("");
                let lvl_filter = LogLevel::parse_filter(lvl_str);

                let mut matched = Vec::new();
                for i in 0..self.ring.len() {
                    if let Some(e) = self.ring.get(i) {
                        if e.seq <= since_seq {
                            continue;
                        }
                        if !e.level.matches_filter(lvl_filter) {
                            continue;
                        }
                        if !contains_ascii_ci(e.as_str(), &filter) {
                            continue;
                        }
                        matched.push(format!(
                            r#"{{"seq":{},"ts_ms":{},"level":"{}","line":"{}"}}"#,
                            e.seq,
                            e.ts_ms,
                            e.level.as_str(),
                            json_esc(e.as_str())
                        ));
                    }
                }
                let start = matched.len().saturating_sub(limit);
                let slice = &matched[start..];
                let resp = format!(
                    r#"{{"ok":true,"latest_seq":{},"returned":{},"entries":[{}]}}"#,
                    self.ring.latest_seq(),
                    slice.len(),
                    slice.join(",")
                );
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_log_search" => {
                let raw_q = json_get_str(arguments_json, "query").unwrap_or("");
                let q = unescape_json_str(raw_q, &mut dec).to_string();
                let limit = json_get_i64(arguments_json, "limit").unwrap_or(32).clamp(1, 128) as usize;
                let lvl_filter = LogLevel::parse_filter(json_get_str(arguments_json, "level").unwrap_or(""));
                let mut matched = Vec::new();
                for i in 0..self.ring.len() {
                    if let Some(e) = self.ring.get(i) {
                        if e.level.matches_filter(lvl_filter) && contains_ascii_ci(e.as_str(), &q) {
                            matched.push(format!(
                                r#"{{"seq":{},"ts_ms":{},"level":"{}","line":"{}"}}"#,
                                e.seq,
                                e.ts_ms,
                                e.level.as_str(),
                                json_esc(e.as_str())
                            ));
                        }
                    }
                }
                let start = matched.len().saturating_sub(limit);
                let slice = &matched[start..];
                let resp = format!(
                    r#"{{"ok":true,"returned":{},"entries":[{}]}}"#,
                    slice.len(),
                    slice.join(",")
                );
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_log_mark" => {
                let raw_lbl = json_get_str(arguments_json, "label").unwrap_or("mark");
                let lbl = unescape_json_str(raw_lbl, &mut dec).to_string();
                let line = format!("[MARK] {lbl}");
                let seq = self.ring.push_line(
                    self.start.elapsed().as_millis() as u64,
                    Some(LogLevel::Mark),
                    &line,
                );
                let resp = format!(r#"{{"ok":true,"seq":{},"label":"{}"}}"#, seq, json_esc(&lbl));
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_log_clear" => {
                self.ring.clear();
                let resp = format!(r#"{{"ok":true,"latest_seq":{}}}"#, self.ring.latest_seq());
                send_tool_text(writer, id_raw, &resp, false);
            }
            _ => send_tool_text(writer, id_raw, "Unknown tool", true),
        }
    }
}

fn main() {
    let pin_str = env::args().nth(1).unwrap_or_else(|| "123456".to_string());
    let mut pin = [0u8; 6];
    pin.copy_from_slice(&pin_str.as_bytes()[..6]);
    let mut auth = AuthGuard::new(pin);
    let mut ring = LogRing::new();
    ring.push_line(10, None, "[Vulkan Rust Samples] 60.0 fps");
    ring.push_line(20, None, "[RADV] WARN: pipeline cache miss");
    ring.push_line(30, None, "[App] ERROR: shader validation failed");

    let start = Instant::now();
    let mut handler = MockLogHandler { ring, start };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    println!("READY {port}");
    let _ = std::io::stdout().flush();

    for stream in listener.incoming().flatten() {
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        let mut first = String::new();
        if reader.read_line(&mut first).unwrap_or(0) == 0 {
            continue;
        }
        let Some(req) = parse_http_request_line(&first) else {
            continue;
        };
        let mut pin_hdr = String::new();
        let mut content_len = 0usize;
        loop {
            let mut h = String::new();
            let n = reader.read_line(&mut h).unwrap_or(0);
            if n == 0 || h == "\r\n" || h == "\n" {
                break;
            }
            if let Some(p) = parse_pin_header(&h) {
                pin_hdr = p.to_string();
            } else if let Some(cl) = parse_content_length_header(&h) {
                content_len = cl;
            }
        }
        let mut body_bytes = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body_bytes).is_err() {
            continue;
        }
        let body = String::from_utf8_lossy(&body_bytes).to_string();

        if req.method == HttpMethod::Options {
            send_cors_preflight(&mut writer);
        } else if req.path == "/mcp" || req.path == "/mcp/" {
            if req.method == HttpMethod::Get || req.method == HttpMethod::Delete {
                handle_mcp_http(req.method, "", &mut handler, &mut writer);
                continue;
            }
            if pin_hdr.is_empty() {
                send_pin_required(&mut writer);
                continue;
            }
            match auth.verify(pin_hdr.as_bytes(), start.elapsed().as_millis() as u64) {
                AuthOutcome::Accepted => handle_mcp_http(req.method, &body, &mut handler, &mut writer),
                other => send_auth_failure(&mut writer, other),
            }
        } else {
            send_http_response(&mut writer, "404 Not Found", "application/json", b"{\"ok\":false}", true);
        }
    }
}
