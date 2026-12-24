//! `ps5-logd` — Native `#![no_std]` Rust PS5 Real-Time Log Stream MCP Server.
//! Built on `renan-marcel/ps5-mcp-core` + `renan-marcel/PS5_PayloadSDK`.
#![cfg_attr(not(test), no_std)]

use core::ffi::{c_char, c_int};
use core::fmt::Write;

use ps5_log_core::{
    contains_ascii_ci, LogLevel, LogRing, DEFAULT_PORT, MCP_INSTRUCTIONS, MCP_TOOLS_JSON, VERSION,
};
use ps5_mcp_core::buf::{write_json_escaped, StackBuf};
use ps5_mcp_core::http::HttpWriter;
use ps5_mcp_core::json::{json_get_i64, json_get_str, unescape_json_str};
use ps5_mcp_core::mcp::{send_tool_text, McpServerInfo, McpToolHandler};
use ps5_mcp_runtime::{now_ms, run_daemon, DaemonConfig, Ps5McpApp};

const WEB_UI_HTML: &str = include_str!("web_ui.html");

extern "C" {
    fn ps5_log_klog_open() -> i32;
    fn ps5_log_klog_read_chunk(out_buf: *mut u8, cap: u32) -> i32;
}

/// Two-pass streaming JSON-escaped `TextContent` response supporting full ring
/// buffer responses with zero heap allocation.
fn send_streaming_tool_text<W: HttpWriter>(
    writer: &mut W,
    id_raw: &str,
    raw_text: &str,
    is_error: bool,
) {
    let mut prefix = StackBuf::<160>::new();
    let _ = write!(
        prefix,
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"",
        id_raw
    );
    let suffix: &[u8] = if is_error {
        b"\"}],\"isError\":true}}"
    } else {
        b"\"}],\"isError\":false}}"
    };

    let mut escaped_len = 0usize;
    for b in raw_text.bytes() {
        escaped_len += match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' => 2,
            0x00..=0x1F => 6,
            _ => 1,
        };
    }

    let total_len = prefix.len() + escaped_len + suffix.len();
    let mut hdr = StackBuf::<512>::new();
    let _ = write!(
        hdr,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: X-PIN, Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version\r\nAccess-Control-Expose-Headers: Mcp-Session-Id\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        total_len
    );
    if !writer.write_all(hdr.as_bytes()) || !writer.write_all(prefix.as_bytes()) {
        return;
    }

    let mut chunk = [0u8; 512];
    let mut pos = 0usize;
    for b in raw_text.bytes() {
        if pos + 8 > chunk.len() {
            if !writer.write_all(&chunk[..pos]) {
                return;
            }
            pos = 0;
        }
        match b {
            b'"' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'"';
                pos += 2;
            }
            b'\\' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'\\';
                pos += 2;
            }
            b'\n' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'n';
                pos += 2;
            }
            b'\r' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b'r';
                pos += 2;
            }
            b'\t' => {
                chunk[pos] = b'\\';
                chunk[pos + 1] = b't';
                pos += 2;
            }
            0x00..=0x1F => {
                let mut tmp = StackBuf::<8>::new();
                let _ = write!(tmp, "\\u{:04x}", b);
                let tb = tmp.as_bytes();
                chunk[pos..pos + tb.len()].copy_from_slice(tb);
                pos += tb.len();
            }
            _ => {
                chunk[pos] = b;
                pos += 1;
            }
        }
    }
    if pos > 0 && !writer.write_all(&chunk[..pos]) {
        return;
    }
    let _ = writer.write_all(suffix);
}

struct LogApp {
    fw_buf: StackBuf<64>,
    ring: LogRing,
    klog_ok: bool,
}

impl LogApp {
    const fn new() -> Self {
        Self {
            fw_buf: StackBuf::new(),
            ring: LogRing::new(),
            klog_ok: false,
        }
    }

    fn drain_klog(&mut self, ts: u64) {
        self.klog_ok = unsafe { ps5_log_klog_open() } != 0;
        if !self.klog_ok {
            return;
        }
        let mut buf = [0u8; 512];
        for _ in 0..32 {
            let n = unsafe { ps5_log_klog_read_chunk(buf.as_mut_ptr(), buf.len() as u32) };
            if n <= 0 {
                break;
            }
            self.ring.ingest_chunk(ts, &buf[..n as usize]);
        }
        self.ring.flush_partial(ts);
    }

    fn send_filtered<W: HttpWriter>(
        &self,
        writer: &mut W,
        id_raw: &str,
        since_seq: u64,
        filter: &str,
        lvl_filter: Option<LogLevel>,
        limit: usize,
    ) {
        // First collect matching indices (up to RING_CAP=256) on stack.
        let mut indices = [0u16; 256];
        let mut mcount = 0usize;
        for i in 0..self.ring.len() {
            if let Some(e) = self.ring.get(i) {
                if e.seq <= since_seq {
                    continue;
                }
                if !e.level.matches_filter(lvl_filter) {
                    continue;
                }
                if !contains_ascii_ci(e.as_str(), filter) {
                    continue;
                }
                if mcount < indices.len() {
                    indices[mcount] = i as u16;
                    mcount += 1;
                }
            }
        }
        let start = mcount.saturating_sub(limit);
        let returned = mcount - start;

        let mut out = StackBuf::<16384>::new();
        let _ = write!(
            out,
            "{{\"ok\":true,\"latest_seq\":{},\"returned\":{},\"entries\":[",
            self.ring.latest_seq(),
            returned
        );
        for (pos, &idx) in indices[start..mcount].iter().enumerate() {
            if let Some(e) = self.ring.get(idx as usize) {
                if pos > 0 {
                    let _ = out.write_str(",");
                }
                let _ = write!(
                    out,
                    "{{\"seq\":{},\"ts_ms\":{},\"level\":\"{}\",\"line\":\"",
                    e.seq,
                    e.ts_ms,
                    e.level.as_str()
                );
                write_json_escaped(&mut out, e.as_str());
                let _ = out.write_str("\"}");
            }
        }
        let _ = out.write_str("]}");
        send_streaming_tool_text(writer, id_raw, out.as_str(), false);
    }
}

impl McpToolHandler for LogApp {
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
        let ts = now_ms();
        self.drain_klog(ts);

        match name {
            "ps5_log_status" => {
                let mut out = StackBuf::<512>::new();
                let _ = out.write_str("{\"ok\":true,\"name\":\"ps5-logd\",\"version\":\"");
                let _ = out.write_str(VERSION);
                let _ = out.write_str("\",\"fw\":\"");
                write_json_escaped(&mut out, self.fw_buf.as_str());
                let _ = write!(
                    out,
                    "\",\"klog_available\":{},\"buffered\":{},\"total_ingested\":{},\"oldest_seq\":{},\"latest_seq\":{},\"error_count\":{},\"warn_count\":{}}}",
                    self.klog_ok,
                    self.ring.len(),
                    self.ring.total_ingested(),
                    self.ring.oldest_seq(),
                    self.ring.latest_seq(),
                    self.ring.error_count(),
                    self.ring.warn_count()
                );
                send_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_log_tail" => {
                let limit = json_get_i64(arguments_json, "limit").unwrap_or(40).clamp(1, 128) as usize;
                let since_seq = json_get_i64(arguments_json, "since_seq").unwrap_or(0).max(0) as u64;
                let raw_f = json_get_str(arguments_json, "filter").unwrap_or("");
                let mut fdec = [0u8; 96];
                let filter = unescape_json_str(raw_f, &mut fdec);
                let lvl = LogLevel::parse_filter(json_get_str(arguments_json, "level").unwrap_or(""));
                self.send_filtered(writer, id_raw, since_seq, filter, lvl, limit);
            }
            "ps5_log_search" => {
                let raw_q = json_get_str(arguments_json, "query").unwrap_or("");
                let mut qdec = [0u8; 96];
                let query = unescape_json_str(raw_q, &mut qdec);
                if query.is_empty() {
                    send_tool_text(writer, id_raw, "query must not be empty", true);
                    return;
                }
                let limit = json_get_i64(arguments_json, "limit").unwrap_or(32).clamp(1, 128) as usize;
                let lvl = LogLevel::parse_filter(json_get_str(arguments_json, "level").unwrap_or(""));
                self.send_filtered(writer, id_raw, 0, query, lvl, limit);
            }
            "ps5_log_mark" => {
                let raw_lbl = json_get_str(arguments_json, "label").unwrap_or("mark");
                let mut ldec = [0u8; 96];
                let lbl = unescape_json_str(raw_lbl, &mut ldec);
                let mut line = StackBuf::<140>::new();
                let _ = line.write_str("[MARK] ");
                let _ = line.write_str(lbl);
                let seq = self.ring.push_line(ts, Some(LogLevel::Mark), line.as_str());
                let mut out = StackBuf::<256>::new();
                let _ = write!(out, "{{\"ok\":true,\"seq\":{},\"label\":\"", seq);
                write_json_escaped(&mut out, lbl);
                let _ = out.write_str("\"}");
                send_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_log_clear" => {
                self.ring.clear();
                let mut out = StackBuf::<128>::new();
                let _ = write!(out, "{{\"ok\":true,\"latest_seq\":{}}}", self.ring.latest_seq());
                send_tool_text(writer, id_raw, out.as_str(), false);
            }
            _ => send_tool_text(writer, id_raw, "Unknown tool", true),
        }
    }
}

impl Ps5McpApp for LogApp {
    fn status_json(&mut self, fw: &str, out: &mut StackBuf<512>) {
        self.fw_buf.clear();
        let _ = self.fw_buf.write_str(fw);
        self.drain_klog(now_ms());
        let _ = out.write_str("{\"ok\":true,\"name\":\"ps5-logd\",\"version\":\"");
        let _ = out.write_str(VERSION);
        let _ = out.write_str("\",\"fw\":\"");
        write_json_escaped(out, fw);
        let _ = write!(
            out,
            "\",\"klog_available\":{},\"buffered\":{},\"latest_seq\":{}}}",
            self.klog_ok,
            self.ring.len(),
            self.ring.latest_seq()
        );
    }

    fn web_ui_html(&self) -> Option<&'static str> {
        Some(WEB_UI_HTML)
    }

    fn on_tick(&mut self, now: u64) {
        self.drain_klog(now);
    }
}

const CONFIG: DaemonConfig = DaemonConfig {
    app_name: "ps5-logd",
    version: VERSION,
    comm_prefix: c"ps5-logd",
    data_dir: c"/data/ps5-log-mcp",
    pin_path: c"/data/ps5-log-mcp/pin.txt",
    quiet_path: c"/data/ps5-log-mcp/quiet",
    default_port: DEFAULT_PORT,
};

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn main(argc: c_int, argv: *const *const c_char, _envp: *const *const c_char) -> c_int {
    // Store LogApp in static BSS so the 48 KiB ring buffer never sits on the thread stack.
    static mut APP: LogApp = LogApp::new();
    #[allow(static_mut_refs)]
    let app = unsafe { &mut APP };
    run_daemon(argc, argv, &CONFIG, app)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    extern "C" {
        fn abort() -> !;
    }
    unsafe { abort() }
}
