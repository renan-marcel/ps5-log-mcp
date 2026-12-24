//! Host-side mock unified PS5 log + crash MCP server powered by `ps5-mcp-core` + `ps5-log-core`
//! for validating compatibility with the official MCP Python SDK `streamable_http_client`.

use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::time::Instant;

use ps5_log_core::{
    contains_ascii_ci, extract_crash_summary, is_safe_report_id, parse_hex_u64,
    parse_klog_report_id, KlogPipeline, LogLevel, MCP_INSTRUCTIONS, MCP_TOOLS_JSON, VERSION,
};
use ps5_mcp_core::auth::{AuthGuard, AuthOutcome};
use ps5_mcp_core::buf::StackBuf;
use ps5_mcp_core::http::{
    parse_content_length_header, parse_http_request_line, parse_pin_header, send_auth_failure,
    send_cors_preflight, send_http_response, send_pin_required, HttpMethod, HttpWriter,
};
use ps5_mcp_core::json::{json_get_i64, json_get_str, unescape_json_str};
use ps5_mcp_core::mcp::{handle_mcp_http, send_tool_text, McpServerInfo, McpToolHandler};

struct MockUnifiedHandler {
    pipe: Box<KlogPipeline>,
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

fn send_large_tool_text<W: HttpWriter>(
    writer: &mut W,
    id_raw: &str,
    raw_text: &str,
    is_error: bool,
) {
    let body = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}],\"isError\":{}}}}}",
        id_raw,
        json_esc(raw_text),
        is_error
    );
    send_http_response(writer, "200 OK", "application/json", body.as_bytes(), true);
}

impl McpToolHandler for MockUnifiedHandler {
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
        let mut dec = [0u8; 512];
        match name {
            "ps5_log_status" => {
                let resp = format!(
                    r#"{{"ok":true,"name":"ps5-logd","version":"{VERSION}","fw":"FW13.60","klog_available":true,"buffered":{},"total_ingested":{},"oldest_seq":{},"latest_seq":{},"error_count":{},"warn_count":{},"crash_reports_captured":{}}}"#,
                    self.pipe.ring.len(),
                    self.pipe.ring.total_ingested(),
                    self.pipe.ring.oldest_seq(),
                    self.pipe.ring.latest_seq(),
                    self.pipe.ring.error_count(),
                    self.pipe.ring.warn_count(),
                    self.pipe.crashes.report_count(),
                );
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_log_tail" => {
                let limit = json_get_i64(arguments_json, "limit").unwrap_or(40).clamp(1, 128) as usize;
                let since_seq = json_get_i64(arguments_json, "since_seq").unwrap_or(0).max(0) as u64;
                let raw_filter = json_get_str(arguments_json, "filter").unwrap_or("");
                let filter = unescape_json_str(raw_filter, &mut dec).to_string();
                let lvl_filter = LogLevel::parse_filter(json_get_str(arguments_json, "level").unwrap_or(""));

                let mut matched = Vec::new();
                for i in 0..self.pipe.ring.len() {
                    if let Some(e) = self.pipe.ring.get(i) {
                        if e.seq <= since_seq
                            || !e.level.matches_filter(lvl_filter)
                            || !contains_ascii_ci(e.as_str(), &filter)
                        {
                            continue;
                        }
                        matched.push(format!(
                            r#"{{"seq":{},"ts_ms":{},"level":"{}","truncated":{},"line":"{}"}}"#,
                            e.seq,
                            e.ts_ms,
                            e.level.as_str(),
                            e.truncated,
                            json_esc(e.as_str())
                        ));
                    }
                }
                let start = matched.len().saturating_sub(limit);
                let slice = &matched[start..];
                let resp = format!(
                    r#"{{"ok":true,"latest_seq":{},"returned":{},"entries":[{}]}}"#,
                    self.pipe.ring.latest_seq(),
                    slice.len(),
                    slice.join(",")
                );
                send_large_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_log_search" => {
                let raw_q = json_get_str(arguments_json, "query").unwrap_or("");
                let q = unescape_json_str(raw_q, &mut dec).to_string();
                let limit = json_get_i64(arguments_json, "limit").unwrap_or(32).clamp(1, 128) as usize;
                let lvl_filter = LogLevel::parse_filter(json_get_str(arguments_json, "level").unwrap_or(""));
                let mut matched = Vec::new();
                for i in 0..self.pipe.ring.len() {
                    if let Some(e) = self.pipe.ring.get(i) {
                        if e.level.matches_filter(lvl_filter) && contains_ascii_ci(e.as_str(), &q) {
                            matched.push(format!(
                                r#"{{"seq":{},"ts_ms":{},"level":"{}","truncated":{},"line":"{}"}}"#,
                                e.seq,
                                e.ts_ms,
                                e.level.as_str(),
                                e.truncated,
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
                send_large_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_log_mark" => {
                let raw_lbl = json_get_str(arguments_json, "label").unwrap_or("mark");
                let lbl = unescape_json_str(raw_lbl, &mut dec).to_string();
                let line = format!("[MARK] {lbl}");
                let (seq, _) = self.pipe.push_line(
                    self.start.elapsed().as_millis() as u64,
                    Some(LogLevel::Mark),
                    &line,
                    false,
                );
                let resp = format!(r#"{{"ok":true,"seq":{},"label":"{}"}}"#, seq, json_esc(&lbl));
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_log_clear" => {
                self.pipe.clear_log_ring();
                let resp = format!(r#"{{"ok":true,"latest_seq":{}}}"#, self.pipe.ring.latest_seq());
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_crash_status" => {
                let resp = format!(
                    r#"{{"ok":true,"name":"ps5-logd","version":"{VERSION}","fw":"FW13.60","klog_available":true,"klog_owner":"ps5-logd","in_memory_reports":{},"total_crashes_detected":{},"disk_reports":0,"report_count":{}}}"#,
                    self.pipe.crashes.report_count(),
                    self.pipe.crashes.total_detected(),
                    self.pipe.crashes.report_count(),
                );
                send_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_crash_list_reports" => {
                let mut items = Vec::new();
                for i in 0..self.pipe.crashes.report_count() {
                    if let Some(r) = self.pipe.crashes.get_newest(i) {
                        let sig = r.summary.signal.unwrap_or(if r.summary.has_panic { "PANIC" } else { "UNKNOWN" });
                        items.push(format!(
                            r#"{{"report_id":"klog/crash_{}","source":"klog","signal":"{}","module":"{}","seq_start":{},"trigger_seq":{},"seq_end":{},"size_bytes":{},"truncated":{}}}"#,
                            r.id,
                            sig,
                            json_esc(r.module_str()),
                            r.seq_start,
                            r.trigger_seq,
                            r.seq_end,
                            r.text_len,
                            r.truncated
                        ));
                    }
                }
                let resp = format!(
                    r#"{{"ok":true,"total_reports":{},"returned":{},"reports":[{}]}}"#,
                    items.len(),
                    items.len(),
                    items.join(",")
                );
                send_large_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_crash_read_report" => {
                let raw_id = json_get_str(arguments_json, "report_id").unwrap_or("");
                let id = unescape_json_str(raw_id, &mut dec).to_string();
                if !is_safe_report_id(&id) {
                    send_tool_text(writer, id_raw, "Invalid report_id", true);
                    return;
                }
                let Some(num) = parse_klog_report_id(&id) else {
                    send_tool_text(writer, id_raw, "Report not found", true);
                    return;
                };
                let Some(rep) = self.pipe.crashes.find_by_id(num) else {
                    send_tool_text(writer, id_raw, "Report not found", true);
                    return;
                };
                let resp = format!(
                    r#"{{"ok":true,"report_id":"{}","offset":0,"bytes_read":{},"file_size":{},"truncated":{},"seq_start":{},"trigger_seq":{},"seq_end":{},"text":"{}"}}"#,
                    id,
                    rep.text_len,
                    rep.text_len,
                    rep.truncated,
                    rep.seq_start,
                    rep.trigger_seq,
                    rep.seq_end,
                    json_esc(rep.text_str())
                );
                send_large_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_crash_klog_tail" => {
                let raw_f = json_get_str(arguments_json, "filter").unwrap_or("");
                let filter = unescape_json_str(raw_f, &mut dec).to_string();
                let mut text = String::new();
                for i in 0..self.pipe.ring.len() {
                    if let Some(e) = self.pipe.ring.get(i) {
                        if contains_ascii_ci(e.as_str(), &filter) {
                            text.push_str(e.as_str());
                            text.push('\n');
                        }
                    }
                }
                let resp = format!(
                    r#"{{"ok":true,"source":"log_ring","bytes_read":{},"filtered_bytes":{},"text":"{}"}}"#,
                    text.len(),
                    text.len(),
                    json_esc(&text)
                );
                send_large_tool_text(writer, id_raw, &resp, false);
            }
            "ps5_crash_extract_addresses" => {
                let base = parse_hex_u64(json_get_str(arguments_json, "load_base").unwrap_or("0x0"))
                    .unwrap_or(0);
                let raw_id = json_get_str(arguments_json, "report_id").unwrap_or("");
                let raw_text = json_get_str(arguments_json, "text").unwrap_or("");
                let mut out = StackBuf::<1536>::new();
                if !raw_id.is_empty() {
                    let id = unescape_json_str(raw_id, &mut dec).to_string();
                    let Some(num) = parse_klog_report_id(&id) else {
                        send_tool_text(writer, id_raw, "Invalid report_id", true);
                        return;
                    };
                    let Some(rep) = self.pipe.crashes.find_by_id(num) else {
                        send_tool_text(writer, id_raw, "Report not found", true);
                        return;
                    };
                    rep.summary.write_json(base, &mut out);
                } else {
                    let txt = unescape_json_str(raw_text, &mut dec);
                    extract_crash_summary(txt).write_json(base, &mut out);
                }
                send_large_tool_text(writer, id_raw, out.as_str(), false);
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

    let mut pipe = Box::new(KlogPipeline::with_crash_windows(8, 4));
    pipe.push_line(10, Some(LogLevel::Mark), "[MARK] before_test_crash", false);
    pipe.push_line(15, None, "[Vulkan Rust Samples] 60.0 fps", false);
    pipe.push_line(20, None, "[RADV] WARN: pipeline cache miss", false);
    pipe.push_line(
        30,
        None,
        "[eboot.bin] SIGSEGV fault_addr=0x0000000000000018 load_base=0x0000000800000000",
        false,
    );
    pipe.push_line(
        31,
        None,
        "rip=0x00000008000412a0 rsp=0x00000007ffbfe100 rbp=0x00000007ffbfe140",
        false,
    );
    pipe.push_line(32, None, "#0 0x00000008000412a0", false);
    pipe.push_line(33, None, "#1 0x0000000800012340", false);
    pipe.push_line(34, None, "--- end crash ---", false);

    let start = Instant::now();
    let mut handler = MockUnifiedHandler { pipe, start };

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
