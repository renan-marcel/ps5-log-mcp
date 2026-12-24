//! `ps5-logd` v0.2.0 — Unified Native `#![no_std]` Rust PS5 `/dev/klog` & Crash Triage MCP Server.
//!
//! Single owner of `/dev/klog` on PS5 (:9100): fans out every drained line in order
//! to BOTH `LogRing` (256 lines, BSS) and `CrashDetector` (16 FIFO crash reports with
//! pre/post context, BSS), plus `CrashFsWatcher` for on-disk crash directories.
//! Zero heap allocation and zero SSD writes by default (optional `--persist-crashes <dir>`).
#![cfg_attr(not(test), no_std)]

use core::ffi::{c_char, c_int, CStr};
use core::fmt::Write;

use ps5_log_core::{
    contains_ascii_ci, extract_crash_summary, is_safe_report_id, parse_hex_u64,
    parse_klog_report_id, KlogPipeline, LogLevel, DEFAULT_PORT, MAX_REPORT_TEXT_BYTES,
    MCP_INSTRUCTIONS, MCP_TOOLS_JSON, VERSION,
};
use ps5_mcp_core::buf::{write_json_escaped, StackBuf};
use ps5_mcp_core::http::HttpWriter;
use ps5_mcp_core::json::{json_get_i64, json_get_str, unescape_json_str};
use ps5_mcp_core::mcp::{send_tool_text, McpServerInfo, McpToolHandler};
use ps5_mcp_runtime::{now_ms, run_daemon, DaemonConfig, Ps5McpApp};

const WEB_UI_HTML: &str = include_str!("web_ui.html");
const DISK_ROOT_NAMES: [&str; 4] = ["crash", "temp", "local", "launcher"];

#[repr(C)]
#[derive(Clone, Copy)]
struct Ps5DiskCrashReport {
    root_idx: u32,
    _pad: u32,
    size_bytes: u64,
    mtime_sec: i64,
    name: [u8; 64],
}

impl Default for Ps5DiskCrashReport {
    fn default() -> Self {
        Self {
            root_idx: 0,
            _pad: 0,
            size_bytes: 0,
            mtime_sec: 0,
            name: [0; 64],
        }
    }
}

extern "C" {
    fn ps5_log_klog_open() -> i32;
    fn ps5_log_klog_last_errno() -> i32;
    fn ps5_log_klog_close();
    fn ps5_log_klog_read_chunk(out_buf: *mut u8, cap: u32) -> i32;
    fn ps5_log_run_klog_probe() -> i32;
    fn ps5_crash_fs_list_reports(
        search: *const c_char,
        out: *mut Ps5DiskCrashReport,
        max_out: u32,
        total_out: *mut u32,
    ) -> u32;
    fn ps5_crash_fs_read_slice(
        root_idx: u32,
        filename: *const c_char,
        offset: u64,
        out_buf: *mut u8,
        max_bytes: u32,
        file_size_out: *mut u64,
    ) -> i32;
    fn ps5_crash_persist_atomic(
        dir: *const c_char,
        report_id: u64,
        data: *const u8,
        data_len: u32,
    ) -> i32;
}

/// Two-pass streaming JSON-escaped `TextContent` response (zero heap, arbitrary size).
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

fn parse_disk_report_id(id: &str) -> Option<(u32, [u8; 64])> {
    if !is_safe_report_id(id) {
        return None;
    }
    let (root, file) = id.split_once('/')?;
    let root_idx = match root {
        "crash" => 0,
        "temp" => 1,
        "local" => 2,
        "launcher" => 3,
        _ => return None,
    };
    let mut cname = [0u8; 64];
    let flen = file.len().min(63);
    cname[..flen].copy_from_slice(&file.as_bytes()[..flen]);
    cname[flen] = 0;
    Some((root_idx, cname))
}

fn sanitize_utf8_into<const N: usize>(bytes: &[u8], out: &mut StackBuf<N>) {
    for &b in bytes {
        if b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b) {
            let ch = [b];
            if let Ok(s) = core::str::from_utf8(&ch) {
                let _ = out.write_str(s);
            }
        } else {
            let _ = out.write_str(".");
        }
    }
}

struct UnifiedLogApp {
    fw_buf: StackBuf<64>,
    persist_dir: [u8; 128],
    persist_enabled: bool,
    klog_ok: bool,
    pipe: KlogPipeline,
}

impl UnifiedLogApp {
    const fn new() -> Self {
        Self {
            fw_buf: StackBuf::new(),
            persist_dir: [0; 128],
            persist_enabled: false,
            klog_ok: false,
            pipe: KlogPipeline::new(),
        }
    }

    fn set_persist_dir(&mut self, dir: &str) {
        if dir.is_empty() || dir.len() >= self.persist_dir.len() {
            return;
        }
        self.persist_dir[..dir.len()].copy_from_slice(dir.as_bytes());
        self.persist_dir[dir.len()] = 0;
        self.persist_enabled = true;
    }

    fn persist_if_enabled(persist_enabled: bool, persist_dir: &[u8; 128], cid: u64, crashes: &ps5_log_core::CrashDetector) {
        if !persist_enabled {
            return;
        }
        if let Some(rep) = crashes.find_by_id(cid) {
            unsafe {
                let _ = ps5_crash_persist_atomic(
                    persist_dir.as_ptr().cast(),
                    cid,
                    rep.text.as_ptr(),
                    rep.text_len as u32,
                );
            }
        }
    }

    fn drain_klog(&mut self, ts: u64) {
        self.klog_ok = unsafe { ps5_log_klog_open() } != 0;
        if !self.klog_ok {
            return;
        }
        let persist_enabled = self.persist_enabled;
        let persist_dir = self.persist_dir;
        let mut buf = [0u8; 512];
        for _ in 0..32 {
            let n = unsafe { ps5_log_klog_read_chunk(buf.as_mut_ptr(), buf.len() as u32) };
            if n <= 0 {
                break;
            }
            self.pipe
                .ingest_chunk_with_cb(ts, &buf[..n as usize], |cid, crashes| {
                    Self::persist_if_enabled(persist_enabled, &persist_dir, cid, crashes);
                });
        }
    }

    fn send_filtered_logs<W: HttpWriter>(
        &self,
        writer: &mut W,
        id_raw: &str,
        since_seq: u64,
        filter: &str,
        lvl_filter: Option<LogLevel>,
        limit: usize,
    ) {
        let mut indices = [0u16; 256];
        let mut mcount = 0usize;
        for i in 0..self.pipe.ring.len() {
            if let Some(e) = self.pipe.ring.get(i) {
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
            self.pipe.ring.latest_seq(),
            returned
        );
        for (pos, &idx) in indices[start..mcount].iter().enumerate() {
            if let Some(e) = self.pipe.ring.get(idx as usize) {
                if pos > 0 {
                    let _ = out.write_str(",");
                }
                let _ = write!(
                    out,
                    "{{\"seq\":{},\"ts_ms\":{},\"level\":\"{}\",\"truncated\":{},\"line\":\"",
                    e.seq,
                    e.ts_ms,
                    e.level.as_str(),
                    e.truncated
                );
                write_json_escaped(&mut out, e.as_str());
                let _ = out.write_str("\"}");
            }
        }
        let _ = out.write_str("]}");
        send_streaming_tool_text(writer, id_raw, out.as_str(), false);
    }
}

impl McpToolHandler for UnifiedLogApp {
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
                let last_err = unsafe { ps5_log_klog_last_errno() };
                let mut out = StackBuf::<640>::new();
                let _ = out.write_str("{\"ok\":true,\"name\":\"ps5-logd\",\"version\":\"");
                let _ = out.write_str(VERSION);
                let _ = out.write_str("\",\"fw\":\"");
                write_json_escaped(&mut out, self.fw_buf.as_str());
                let _ = write!(
                    out,
                    "\",\"klog_available\":{},\"klog_errno\":{},\"buffered\":{},\"total_ingested\":{},\"oldest_seq\":{},\"latest_seq\":{},\"error_count\":{},\"warn_count\":{},\"crash_reports_captured\":{},\"total_crashes_detected\":{}}}",
                    self.klog_ok,
                    last_err,
                    self.pipe.ring.len(),
                    self.pipe.ring.total_ingested(),
                    self.pipe.ring.oldest_seq(),
                    self.pipe.ring.latest_seq(),
                    self.pipe.ring.error_count(),
                    self.pipe.ring.warn_count(),
                    self.pipe.crashes.report_count(),
                    self.pipe.crashes.total_detected()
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
                self.send_filtered_logs(writer, id_raw, since_seq, filter, lvl, limit);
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
                self.send_filtered_logs(writer, id_raw, 0, query, lvl, limit);
            }
            "ps5_log_mark" => {
                let raw_lbl = json_get_str(arguments_json, "label").unwrap_or("mark");
                let mut ldec = [0u8; 96];
                let lbl = unescape_json_str(raw_lbl, &mut ldec);
                let mut line = StackBuf::<140>::new();
                let _ = line.write_str("[MARK] ");
                let _ = line.write_str(lbl);
                let (seq, completed) =
                    self.pipe
                        .push_line(ts, Some(LogLevel::Mark), line.as_str(), false);
                if let Some(cid) = completed {
                    Self::persist_if_enabled(
                        self.persist_enabled,
                        &self.persist_dir,
                        cid,
                        &self.pipe.crashes,
                    );
                }
                let mut out = StackBuf::<256>::new();
                let _ = write!(out, "{{\"ok\":true,\"seq\":{},\"label\":\"", seq);
                write_json_escaped(&mut out, lbl);
                let _ = out.write_str("\"}");
                send_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_log_clear" => {
                self.pipe.clear_log_ring();
                let mut out = StackBuf::<128>::new();
                let _ = write!(
                    out,
                    "{{\"ok\":true,\"latest_seq\":{}}}",
                    self.pipe.ring.latest_seq()
                );
                send_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_crash_status" => {
                let mut disk_total = 0u32;
                let _ = unsafe {
                    ps5_crash_fs_list_reports(
                        core::ptr::null(),
                        core::ptr::null_mut(),
                        0,
                        &mut disk_total,
                    )
                };
                let in_mem = self.pipe.crashes.report_count();
                let mut out = StackBuf::<640>::new();
                let _ = out.write_str("{\"ok\":true,\"name\":\"ps5-logd\",\"version\":\"");
                let _ = out.write_str(VERSION);
                let _ = out.write_str("\",\"fw\":\"");
                write_json_escaped(&mut out, self.fw_buf.as_str());
                let _ = write!(
                    out,
                    "\",\"klog_available\":{},\"klog_owner\":\"ps5-logd\",\"in_memory_reports\":{},\"total_crashes_detected\":{},\"disk_reports\":{},\"report_count\":{},\"persist_enabled\":{},\"roots\":[\"/data/crash\",\"/user/temp\",\"/data/ps5-crash-mcp\",\"/data/ps5launcher\"]}}",
                    self.klog_ok,
                    in_mem,
                    self.pipe.crashes.total_detected(),
                    disk_total,
                    in_mem + (disk_total as usize),
                    self.persist_enabled
                );
                send_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_crash_list_reports" => {
                let limit = json_get_i64(arguments_json, "limit").unwrap_or(20).clamp(1, 32) as usize;
                let raw_search = json_get_str(arguments_json, "search").unwrap_or("");
                let mut sdec = [0u8; 64];
                let search = unescape_json_str(raw_search, &mut sdec);
                let mut csearch = [0u8; 64];
                let slen = search.len().min(63);
                csearch[..slen].copy_from_slice(&search.as_bytes()[..slen]);
                csearch[slen] = 0;

                let mut disk_reps = [Ps5DiskCrashReport::default(); 32];
                let mut disk_total = 0u32;
                let disk_count = unsafe {
                    ps5_crash_fs_list_reports(
                        csearch.as_ptr().cast(),
                        disk_reps.as_mut_ptr(),
                        limit as u32,
                        &mut disk_total,
                    )
                } as usize;

                let mem_total = self.pipe.crashes.report_count();
                let mut out = StackBuf::<8192>::new();
                let mut returned = 0usize;
                let mut body = StackBuf::<7680>::new();

                // 1. In-memory captured klog crash reports (newest first)
                for i in 0..mem_total {
                    if returned >= limit {
                        break;
                    }
                    if let Some(r) = self.pipe.crashes.get_newest(i) {
                        let sig = r.summary.signal.unwrap_or(if r.summary.has_panic {
                            "PANIC"
                        } else {
                            "UNKNOWN"
                        });
                        if !search.is_empty()
                            && !contains_ascii_ci("klog", search)
                            && !contains_ascii_ci(sig, search)
                            && !contains_ascii_ci(r.module_str(), search)
                        {
                            continue;
                        }
                        if returned > 0 {
                            let _ = body.write_str(",");
                        }
                        let _ = write!(
                            body,
                            "{{\"report_id\":\"klog/crash_{}\",\"source\":\"klog\",\"signal\":\"{}\",\"module\":\"",
                            r.id, sig
                        );
                        write_json_escaped(&mut body, r.module_str());
                        let _ = write!(
                            body,
                            "\",\"seq_start\":{},\"trigger_seq\":{},\"seq_end\":{},\"ts_ms\":{},\"size_bytes\":{},\"truncated\":{},\"complete\":{}}}",
                            r.seq_start,
                            r.trigger_seq,
                            r.seq_end,
                            r.ts_ms,
                            r.text_len,
                            r.truncated,
                            r.complete
                        );
                        returned += 1;
                    }
                }

                // 2. On-disk crash reports
                for r in disk_reps.iter().take(disk_count) {
                    if returned >= limit {
                        break;
                    }
                    let root = DISK_ROOT_NAMES
                        .get(r.root_idx as usize)
                        .copied()
                        .unwrap_or("crash");
                    let nlen = r.name.iter().position(|&b| b == 0).unwrap_or(r.name.len());
                    let fname = core::str::from_utf8(&r.name[..nlen]).unwrap_or("");
                    if returned > 0 {
                        let _ = body.write_str(",");
                    }
                    let _ = write!(body, "{{\"report_id\":\"{}/", root);
                    write_json_escaped(&mut body, fname);
                    let _ = write!(
                        body,
                        "\",\"source\":\"disk\",\"size_bytes\":{},\"mtime_sec\":{}}}",
                        r.size_bytes, r.mtime_sec
                    );
                    returned += 1;
                }

                let _ = write!(
                    out,
                    "{{\"ok\":true,\"total_reports\":{},\"returned\":{},\"reports\":[{}]}}",
                    mem_total + (disk_total as usize),
                    returned,
                    body.as_str()
                );
                send_streaming_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_crash_read_report" => {
                let raw_id = json_get_str(arguments_json, "report_id").unwrap_or("");
                let mut idec = [0u8; 96];
                let id = unescape_json_str(raw_id, &mut idec);
                if !is_safe_report_id(id) {
                    send_tool_text(writer, id_raw, "Invalid report_id", true);
                    return;
                }
                let offset = json_get_i64(arguments_json, "offset").unwrap_or(0).max(0) as usize;
                let max_bytes = json_get_i64(arguments_json, "max_bytes")
                    .unwrap_or(4096)
                    .clamp(64, MAX_REPORT_TEXT_BYTES as i64) as usize;

                if let Some(num) = parse_klog_report_id(id) {
                    let Some(rep) = self.pipe.crashes.find_by_id(num) else {
                        send_tool_text(writer, id_raw, "In-memory crash report not found", true);
                        return;
                    };
                    let total = rep.text_len as usize;
                    let slice = if offset < total {
                        let end = (offset + max_bytes).min(total);
                        &rep.text[offset..end]
                    } else {
                        &[]
                    };
                    let txt = core::str::from_utf8(slice).unwrap_or("");
                    let mut out = StackBuf::<13312>::new();
                    let _ = out.write_str("{\"ok\":true,\"report_id\":\"");
                    write_json_escaped(&mut out, id);
                    let _ = write!(
                        out,
                        "\",\"source\":\"klog\",\"offset\":{},\"bytes_read\":{},\"file_size\":{},\"truncated\":{},\"seq_start\":{},\"trigger_seq\":{},\"seq_end\":{},\"ts_ms\":{},\"module\":\"",
                        offset,
                        slice.len(),
                        total,
                        rep.truncated,
                        rep.seq_start,
                        rep.trigger_seq,
                        rep.seq_end,
                        rep.ts_ms
                    );
                    write_json_escaped(&mut out, rep.module_str());
                    let _ = out.write_str("\",\"text\":\"");
                    write_json_escaped(&mut out, txt);
                    let _ = out.write_str("\"}");
                    send_streaming_tool_text(writer, id_raw, out.as_str(), false);
                    return;
                }

                let Some((root_idx, cname)) = parse_disk_report_id(id) else {
                    send_tool_text(writer, id_raw, "Invalid report_id", true);
                    return;
                };
                let read_cap = max_bytes.min(4096) as u32;
                let mut raw = [0u8; 4096];
                let mut fsize = 0u64;
                let n = unsafe {
                    ps5_crash_fs_read_slice(
                        root_idx,
                        cname.as_ptr().cast(),
                        offset as u64,
                        raw.as_mut_ptr(),
                        read_cap,
                        &mut fsize,
                    )
                };
                if n < 0 {
                    let mut err = StackBuf::<128>::new();
                    let _ = write!(err, "Failed to read report (errno={})", -n);
                    send_tool_text(writer, id_raw, err.as_str(), true);
                    return;
                }
                let mut clean = StackBuf::<4096>::new();
                sanitize_utf8_into(&raw[..n as usize], &mut clean);
                let truncated = (offset as u64) + (n as u64) < fsize;

                let mut out = StackBuf::<5120>::new();
                let _ = out.write_str("{\"ok\":true,\"report_id\":\"");
                write_json_escaped(&mut out, id);
                let _ = write!(
                    out,
                    "\",\"source\":\"disk\",\"offset\":{},\"bytes_read\":{},\"file_size\":{},\"truncated\":{},\"text\":\"",
                    offset, n, fsize, truncated
                );
                write_json_escaped(&mut out, clean.as_str());
                let _ = out.write_str("\"}");
                send_streaming_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_crash_klog_tail" => {
                // Directly serves a view of LogRing without opening /dev/klog again!
                let max_bytes = json_get_i64(arguments_json, "max_bytes")
                    .unwrap_or(3072)
                    .clamp(128, 4096) as usize;
                let raw_filter = json_get_str(arguments_json, "filter").unwrap_or("");
                let mut fdec = [0u8; 64];
                let filter = unescape_json_str(raw_filter, &mut fdec);

                // Select newest matching entries that fit within `max_bytes`.
                let mut idxs = [0u16; 256];
                let mut mcount = 0usize;
                let mut acc_bytes = 0usize;
                for rev in 0..self.pipe.ring.len() {
                    let i = self.pipe.ring.len() - 1 - rev;
                    if let Some(e) = self.pipe.ring.get(i) {
                        if !contains_ascii_ci(e.as_str(), filter) {
                            continue;
                        }
                        let need = (e.len as usize) + 1;
                        if acc_bytes + need > max_bytes && mcount > 0 {
                            break;
                        }
                        idxs[mcount] = i as u16;
                        mcount += 1;
                        acc_bytes += need;
                    }
                }

                let mut text = StackBuf::<4096>::new();
                for k in (0..mcount).rev() {
                    if let Some(e) = self.pipe.ring.get(idxs[k] as usize) {
                        let _ = text.write_str(e.as_str());
                        let _ = text.write_str("\n");
                    }
                }

                let mut out = StackBuf::<5120>::new();
                let _ = write!(
                    out,
                    "{{\"ok\":true,\"source\":\"log_ring\",\"bytes_read\":{},\"filtered_bytes\":{},\"text\":\"",
                    text.len(),
                    text.len()
                );
                write_json_escaped(&mut out, text.as_str());
                let _ = out.write_str("\"}");
                send_streaming_tool_text(writer, id_raw, out.as_str(), false);
            }
            "ps5_crash_extract_addresses" => {
                let base_str = json_get_str(arguments_json, "load_base").unwrap_or("0x0");
                let load_base = parse_hex_u64(base_str).unwrap_or(0);
                let raw_text = json_get_str(arguments_json, "text").unwrap_or("");
                let raw_id = json_get_str(arguments_json, "report_id").unwrap_or("");

                let mut out = StackBuf::<2048>::new();
                if !raw_text.is_empty() {
                    let mut tdec = [0u8; 4096];
                    let unesc = unescape_json_str(raw_text, &mut tdec);
                    let summary = extract_crash_summary(unesc);
                    summary.write_json(load_base, &mut out);
                } else if !raw_id.is_empty() {
                    let mut idec = [0u8; 96];
                    let id = unescape_json_str(raw_id, &mut idec);
                    if !is_safe_report_id(id) {
                        send_tool_text(writer, id_raw, "Invalid report_id", true);
                        return;
                    }
                    if let Some(num) = parse_klog_report_id(id) {
                        let Some(rep) = self.pipe.crashes.find_by_id(num) else {
                            send_tool_text(writer, id_raw, "In-memory crash report not found", true);
                            return;
                        };
                        rep.summary.write_json(load_base, &mut out);
                    } else if let Some((root_idx, cname)) = parse_disk_report_id(id) {
                        let mut raw = [0u8; 4096];
                        let mut fsize = 0u64;
                        let n = unsafe {
                            ps5_crash_fs_read_slice(
                                root_idx,
                                cname.as_ptr().cast(),
                                0,
                                raw.as_mut_ptr(),
                                4096,
                                &mut fsize,
                            )
                        };
                        if n < 0 {
                            send_tool_text(writer, id_raw, "Failed to read report_id", true);
                            return;
                        }
                        let mut clean = StackBuf::<4096>::new();
                        sanitize_utf8_into(&raw[..n as usize], &mut clean);
                        extract_crash_summary(clean.as_str()).write_json(load_base, &mut out);
                    } else {
                        send_tool_text(writer, id_raw, "Invalid report_id", true);
                        return;
                    }
                } else {
                    send_tool_text(writer, id_raw, "Provide either report_id or text", true);
                    return;
                }
                send_streaming_tool_text(writer, id_raw, out.as_str(), false);
            }
            _ => send_tool_text(writer, id_raw, "Unknown tool", true),
        }
    }
}

impl Ps5McpApp for UnifiedLogApp {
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
            "\",\"klog_available\":{},\"buffered\":{},\"latest_seq\":{},\"crash_reports\":{}}}",
            self.klog_ok,
            self.pipe.ring.len(),
            self.pipe.ring.latest_seq(),
            self.pipe.crashes.report_count()
        );
    }

    fn web_ui_html(&self) -> Option<&'static str> {
        Some(WEB_UI_HTML)
    }

    fn on_tick(&mut self, now: u64) {
        self.drain_klog(now);
    }

    fn on_shutdown(&mut self) {
        unsafe { ps5_log_klog_close() };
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
    // Store UnifiedLogApp in static BSS (~220 KiB: LogRing + CrashDetector, zero heap).
    static mut APP: UnifiedLogApp = UnifiedLogApp::new();
    #[allow(static_mut_refs)]
    let app = unsafe { &mut APP };

    // Parse optional ps5-logd-specific flags (--klog-probe, --persist-crashes <dir>).
    if argc > 1 && !argv.is_null() {
        let mut i = 1isize;
        while i < argc as isize {
            let p = unsafe { *argv.offset(i) };
            if !p.is_null() {
                if let Ok(arg) = unsafe { CStr::from_ptr(p) }.to_str() {
                    if arg == "--klog-probe" {
                        return unsafe { ps5_log_run_klog_probe() };
                    } else if arg == "--persist-crashes" && i + 1 < argc as isize {
                        let np = unsafe { *argv.offset(i + 1) };
                        if !np.is_null() {
                            if let Ok(dir) = unsafe { CStr::from_ptr(np) }.to_str() {
                                app.set_persist_dir(dir);
                            }
                        }
                        i += 1;
                    }
                }
            }
            i += 1;
        }
    }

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
