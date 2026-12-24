//! Shared `#![no_std]` unified `/dev/klog` pipeline, circular `LogRing` (256 lines),
//! `CrashDetector` dispatch, and 10-tool MCP catalog for `ps5-log-mcp` v0.2.0.
//!
//! Zero heap allocation and zero SSD writes by default. Every drained line from
//! `/dev/klog` (as well as every `[MARK]`) is fanned out in-order with monotonic
//! `(seq, ts_ms)` to BOTH `LogRing` and `CrashDetector` simultaneously so crashes
//! are never lost even when the 256-line ring wraps thousands of times.
#![cfg_attr(not(feature = "std"), no_std)]

pub use ps5_crash_parse::{
    contains_ascii_ci, extract_crash_summary, is_safe_report_id, parse_hex_u64,
    parse_klog_report_id, rebase_address, CapturedCrash, CrashDetector, CrashSummary,
    CRASH_DEFAULT_POST_LINES, CRASH_DEFAULT_PRE_LINES, CRASH_MAX_REPORTS, MAX_LINE_LEN,
    MAX_REPORT_TEXT_BYTES,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_PORT: u16 = 9100;
pub const RING_CAP: usize = 256;

pub const MCP_INSTRUCTIONS: &str = "Unified native no_std Rust PS5 /dev/klog & Crash Triage MCP Server (ps5-logd v0.2.0 on :9100, single owner of /dev/klog). Captures every /dev/klog line in O_NONBLOCK mode into BOTH a 256-line BSS LogRing (ps5_log_*) and a real-time CrashDetector state machine holding up to 16 FIFO crash reports with pre/post context (ps5_crash_*). Zero heap and zero SSD writes by default (optional --persist-crashes <dir>). Use ps5_log_mark to inject timeline markers visible in both log tail and crash reports.";

pub const MCP_TOOLS_JSON: &str = r#"[
{"name":"ps5_log_status","description":"Reports PS5 firmware, ps5-logd version, /dev/klog availability, ring buffer depth, cursor range (oldest_seq..latest_seq), severity counts, and captured crash count.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","properties":{}}},
{"name":"ps5_log_tail","description":"Returns structured log entries from the 256-line BSS ring buffer. Pass since_seq from the previous call to read only new lines incrementally, with optional filter and minimum severity level.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false},"inputSchema":{"type":"object","properties":{"limit":{"type":"integer","default":40,"minimum":1,"maximum":128},"since_seq":{"type":"integer","default":0,"minimum":0,"description":"Return only entries with seq > since_seq."},"filter":{"type":"string","default":"","description":"Optional case-insensitive substring filter."},"level":{"type":"string","enum":["","debug","info","warn","error","mark"],"default":"","description":"Optional severity filter (returns this level or higher, or exact 'mark')."}}}},
{"name":"ps5_log_search","description":"Searches all buffered log entries for a case-insensitive substring and optional severity filter.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["query"],"properties":{"query":{"type":"string","description":"Case-insensitive search substring."},"level":{"type":"string","enum":["","debug","info","warn","error","mark"],"default":""},"limit":{"type":"integer","default":32,"minimum":1,"maximum":128}}}},
{"name":"ps5_log_mark","description":"Injects a synthetic timeline marker ([MARK] <label>) into BOTH the LogRing and CrashDetector timeline to correlate logs and crashes with screenshots or controller inputs.","annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false},"inputSchema":{"type":"object","required":["label"],"properties":{"label":{"type":"string","description":"Short marker label (e.g. before_render_pass)."}}}},
{"name":"ps5_log_clear","description":"Clears the in-memory LogRing while preserving the monotonic sequence counter and captured crash reports.","annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":false},"inputSchema":{"type":"object","properties":{}}},
{"name":"ps5_crash_status","description":"Reports PS5 firmware, unified ps5-logd version, /dev/klog ownership status, captured in-memory crash count, on-disk crash report count, and monitored directories.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","properties":{}}},
{"name":"ps5_crash_list_reports","description":"Lists captured in-memory klog crashes (klog/crash_<id>) and on-disk crash dumps (/data/crash, /user/temp, /data/ps5-crash-mcp, /data/ps5launcher), sorted newest first.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","properties":{"limit":{"type":"integer","default":20,"minimum":1,"maximum":32},"search":{"type":"string","default":"","description":"Optional substring filter on report_id or signal."}}}},
{"name":"ps5_crash_read_report","description":"Reads a bounded slice of a captured klog crash report (klog/crash_<id>) or on-disk crash file (<root>/<filename>). Output is directly compatible with host ps5-crash-symbolizer.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["report_id"],"properties":{"report_id":{"type":"string","description":"Report ID returned by ps5_crash_list_reports (e.g. klog/crash_1 or crash/dump.txt)."},"offset":{"type":"integer","default":0,"minimum":0},"max_bytes":{"type":"integer","default":4096,"minimum":64,"maximum":10240}}}},
{"name":"ps5_crash_klog_tail","description":"Returns a view of the latest /dev/klog lines directly from ps5-logd's in-memory LogRing (zero extra /dev/klog opens), optionally filtered by substring.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false},"inputSchema":{"type":"object","properties":{"max_bytes":{"type":"integer","default":3072,"minimum":128,"maximum":4096},"filter":{"type":"string","default":"","description":"Optional case-insensitive line filter (e.g. panic, SIGSEGV, radv)."}}}},
{"name":"ps5_crash_extract_addresses","description":"Extracts fault signals, registers (rip/rsp/rbp/fault_addr), and unique 64-bit hex addresses (optionally rebased against load_base) from a report_id or inline text.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","properties":{"report_id":{"type":"string","description":"Optional report_id (klog/crash_<id> or <root>/<filename>) to parse."},"text":{"type":"string","description":"Optional inline crash text / backtrace to parse."},"load_base":{"type":"string","default":"0x0","description":"Optional hex ASLR load base address (e.g. 0x0000000800000000) to compute relative ELF offsets."}}}}
]"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
    Mark = 4,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
            LogLevel::Mark => "mark",
        }
    }

    pub fn parse_filter(s: &str) -> Option<Self> {
        match s {
            "debug" | "DEBUG" => Some(LogLevel::Debug),
            "info" | "INFO" => Some(LogLevel::Info),
            "warn" | "WARN" | "warning" => Some(LogLevel::Warn),
            "error" | "ERROR" => Some(LogLevel::Error),
            "mark" | "MARK" => Some(LogLevel::Mark),
            _ => None,
        }
    }

    pub fn matches_filter(self, filter: Option<LogLevel>) -> bool {
        match filter {
            None => true,
            Some(LogLevel::Mark) => self == LogLevel::Mark,
            Some(min) => self >= min,
        }
    }
}

#[derive(Clone, Copy)]
pub struct LogEntry {
    pub seq: u64,
    pub ts_ms: u64,
    pub level: LogLevel,
    pub truncated: bool,
    pub len: u16,
    pub text: [u8; MAX_LINE_LEN],
}

impl LogEntry {
    /// All-zero const constructor so `LogRing` lands strictly in `.bss` (NOBITS).
    pub const fn empty() -> Self {
        Self {
            seq: 0,
            ts_ms: 0,
            level: LogLevel::Debug,
            truncated: false,
            len: 0,
            text: [0; MAX_LINE_LEN],
        }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.text[..self.len as usize]).unwrap_or("")
    }
}

/// Classify a raw `/dev/klog` line into a severity level.
pub fn classify_line(line: &str) -> LogLevel {
    if line.starts_with("[MARK]") {
        return LogLevel::Mark;
    }
    if contains_ascii_ci(line, "panic")
        || contains_ascii_ci(line, "error")
        || contains_ascii_ci(line, "fatal")
        || contains_ascii_ci(line, "sigsegv")
        || contains_ascii_ci(line, "sigbus")
        || contains_ascii_ci(line, "sigabrt")
        || contains_ascii_ci(line, "failed")
    {
        LogLevel::Error
    } else if contains_ascii_ci(line, "warn") || contains_ascii_ci(line, "timeout") {
        LogLevel::Warn
    } else if contains_ascii_ci(line, "debug") || contains_ascii_ci(line, "trace") {
        LogLevel::Debug
    } else {
        LogLevel::Info
    }
}

/// Fixed-capacity in-memory circular log ring buffer (256 lines, zero heap).
pub struct LogRing {
    entries: [LogEntry; RING_CAP],
    head: usize,
    count: usize,
    last_seq: u64,
    total_ingested: u64,
    error_count: u64,
    warn_count: u64,
}

impl Default for LogRing {
    fn default() -> Self {
        Self::new()
    }
}

impl LogRing {
    /// All-zero const constructor so `static mut APP` lands strictly in `.bss` (NOBITS).
    pub const fn new() -> Self {
        Self {
            entries: [LogEntry::empty(); RING_CAP],
            head: 0,
            count: 0,
            last_seq: 0,
            total_ingested: 0,
            error_count: 0,
            warn_count: 0,
        }
    }

    pub fn push_line(
        &mut self,
        ts_ms: u64,
        level_override: Option<LogLevel>,
        line: &str,
        already_truncated: bool,
    ) -> Option<(u64, bool)> {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return None;
        }
        let level = level_override.unwrap_or_else(|| classify_line(trimmed));
        self.last_seq = self.last_seq.saturating_add(1);
        let seq = self.last_seq;
        self.total_ingested = self.total_ingested.saturating_add(1);
        match level {
            LogLevel::Error => self.error_count = self.error_count.saturating_add(1),
            LogLevel::Warn => self.warn_count = self.warn_count.saturating_add(1),
            _ => {}
        }

        let mut e = LogEntry::empty();
        e.seq = seq;
        e.ts_ms = ts_ms;
        e.level = level;
        let bytes = trimmed.as_bytes();
        let line_trunc = already_truncated || bytes.len() > MAX_LINE_LEN;
        e.truncated = line_trunc;
        let mut out_len = 0usize;
        for &b in bytes.iter().take(MAX_LINE_LEN) {
            e.text[out_len] = if (0x20..=0x7E).contains(&b) || b == b'\t' {
                b
            } else {
                b'.'
            };
            out_len += 1;
        }
        e.len = out_len as u16;

        self.entries[self.head] = e;
        self.head = (self.head + 1) % RING_CAP;
        if self.count < RING_CAP {
            self.count += 1;
        }
        Some((seq, line_trunc))
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.count = 0;
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn total_ingested(&self) -> u64 {
        self.total_ingested
    }

    pub fn error_count(&self) -> u64 {
        self.error_count
    }

    pub fn warn_count(&self) -> u64 {
        self.warn_count
    }

    pub fn latest_seq(&self) -> u64 {
        self.last_seq
    }

    pub fn oldest_seq(&self) -> u64 {
        self.get(0).map(|e| e.seq).unwrap_or(0)
    }

    /// Get entry in chronological order (`0` = oldest retained, `len() - 1` = newest).
    pub fn get(&self, idx: usize) -> Option<&LogEntry> {
        if idx >= self.count {
            return None;
        }
        let start = if self.count == RING_CAP { self.head } else { 0 };
        Some(&self.entries[(start + idx) % RING_CAP])
    }
}

/// Single-owner `/dev/klog` fan-out pipeline.
///
/// Reassembles partial lines across `read()` boundaries (explicitly flagging
/// lines longer than `MAX_LINE_LEN` with `truncated = true`) and dispatches
/// EVERY line in order to both `LogRing` and `CrashDetector`.
pub struct KlogPipeline {
    pub ring: LogRing,
    pub crashes: CrashDetector,
    partial: [u8; MAX_LINE_LEN],
    partial_len: usize,
    partial_truncated: bool,
}

impl Default for KlogPipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl KlogPipeline {
    pub const fn new() -> Self {
        Self {
            ring: LogRing::new(),
            crashes: CrashDetector::new(),
            partial: [0; MAX_LINE_LEN],
            partial_len: 0,
            partial_truncated: false,
        }
    }

    pub const fn with_crash_windows(pre_lines: usize, post_lines: usize) -> Self {
        Self {
            ring: LogRing::new(),
            crashes: CrashDetector::with_windows(pre_lines, post_lines),
            partial: [0; MAX_LINE_LEN],
            partial_len: 0,
            partial_truncated: false,
        }
    }

    /// Push a complete line (or `[MARK]`) into BOTH `LogRing` and `CrashDetector`.
    /// Returns `(seq, Option<completed_crash_id>)`.
    pub fn push_line(
        &mut self,
        ts_ms: u64,
        level_override: Option<LogLevel>,
        line: &str,
        already_truncated: bool,
    ) -> (u64, Option<u64>) {
        let Some((seq, trunc)) = self.ring.push_line(ts_ms, level_override, line, already_truncated)
        else {
            return (self.ring.latest_seq(), None);
        };
        let completed = self.crashes.on_line(seq, ts_ms, line, trunc);
        (seq, completed)
    }

    /// Ingest a raw chunk from `/dev/klog`, preserving partial lines across `read()`
    /// calls and dispatching each completed line immediately to `LogRing` + `CrashDetector`.
    /// Invokes `on_crash_complete(report_id)` whenever a crash finishes capturing.
    pub fn ingest_chunk_with_cb<F>(&mut self, ts_ms: u64, chunk: &[u8], mut on_crash_complete: F)
    where
        F: FnMut(u64, &CrashDetector),
    {
        for &b in chunk {
            if b == b'\n' {
                if self.partial_len > 0 {
                    let mut tmp = [0u8; MAX_LINE_LEN];
                    let n = self.partial_len;
                    let trunc = self.partial_truncated;
                    tmp[..n].copy_from_slice(&self.partial[..n]);
                    self.partial_len = 0;
                    self.partial_truncated = false;
                    if let Ok(s) = core::str::from_utf8(&tmp[..n]) {
                        let (_, completed) = self.push_line(ts_ms, None, s, trunc);
                        if let Some(cid) = completed {
                            on_crash_complete(cid, &self.crashes);
                        }
                    }
                }
            } else if b != b'\r' {
                if self.partial_len < MAX_LINE_LEN {
                    self.partial[self.partial_len] = if (0x20..=0x7E).contains(&b) || b == b'\t' {
                        b
                    } else {
                        b'.'
                    };
                    self.partial_len += 1;
                } else {
                    self.partial_truncated = true;
                }
            }
        }
    }

    /// Convenience wrapper without completion callback.
    pub fn ingest_chunk(&mut self, ts_ms: u64, chunk: &[u8]) {
        self.ingest_chunk_with_cb(ts_ms, chunk, |_, _| {});
    }

    /// Flush any pending partial line if desired (e.g. on shutdown).
    pub fn flush_partial(&mut self, ts_ms: u64) -> Option<u64> {
        if self.partial_len == 0 {
            return None;
        }
        let mut tmp = [0u8; MAX_LINE_LEN];
        let n = self.partial_len;
        let trunc = self.partial_truncated;
        tmp[..n].copy_from_slice(&self.partial[..n]);
        self.partial_len = 0;
        self.partial_truncated = false;
        if let Ok(s) = core::str::from_utf8(&tmp[..n]) {
            let (_, completed) = self.push_line(ts_ms, None, s, trunc);
            return completed;
        }
        None
    }

    pub fn clear_log_ring(&mut self) {
        self.ring.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipeline_handles_partial_reads_truncation_and_crash_detection() {
        let mut pipe = KlogPipeline::with_crash_windows(4, 3);
        pipe.ingest_chunk(100, b"[App] frame 1\n[App] SIGSEG");
        assert_eq!(pipe.ring.len(), 1);
        assert_eq!(pipe.crashes.report_count(), 0);

        // Complete the split SIGSEGV line across a second read()
        pipe.ingest_chunk(
            110,
            b"V fault_addr=0x0000000000000008\nrip=0x00000008000412a0\n#0 0x00000008000412a0\n",
        );

        // Overlong line (> MAX_LINE_LEN = 160) must be explicitly marked truncated
        let mut long_line = [b'A'; 220];
        long_line[219] = b'\n';
        pipe.ingest_chunk(120, &long_line);

        assert_eq!(pipe.ring.len(), 5);
        assert!(pipe.ring.get(4).unwrap().truncated);
        assert_eq!(pipe.crashes.report_count(), 1);
        let rep = pipe.crashes.get_newest(0).unwrap();
        assert!(rep.complete);
        assert!(rep.truncated); // inherited from overlong line in post window
        assert_eq!(rep.summary.signal, Some("SIGSEGV"));
        assert_eq!(rep.summary.rip, Some(0x8000412a0));
    }

    #[test]
    fn non_loss_stress_10000_lines_with_midstream_crash_and_bursts() {
        let mut pipe = KlogPipeline::new();
        for i in 1..=10_000u64 {
            if i == 4_995 {
                pipe.push_line(i, Some(LogLevel::Mark), "[MARK] pre_crash_input", false);
            } else if i == 5_000 {
                pipe.push_line(
                    i,
                    None,
                    "[vulkan.elf] SIGBUS fault_addr=0x00000000deadbeef load_base=0x0000000800000000",
                    false,
                );
            } else if i == 5_001 {
                pipe.push_line(
                    i,
                    None,
                    "rip=0x0000000800055500 rsp=0x00000007ff001000 rbp=0x00000007ff001040",
                    false,
                );
            } else if i == 5_002 {
                pipe.push_line(i, None, "#0 0x0000000800055500", false);
            } else {
                pipe.push_line(i, None, "[Game] high-frequency burst log", false);
            }
        }

        // LogRing wrapped ~39 times and only keeps the last 256 lines (9745..=10000),
        // yet CrashDetector retained 100% of the crash at seq 5000 with full context!
        assert_eq!(pipe.ring.len(), RING_CAP);
        assert_eq!(pipe.ring.oldest_seq(), 10_000 - (RING_CAP as u64) + 1);
        assert_eq!(pipe.crashes.report_count(), 1);

        let rep = pipe.crashes.get_newest(0).unwrap();
        assert!(rep.complete);
        assert_eq!(rep.trigger_seq, 5_000);
        assert_eq!(rep.seq_start, 4_968);
        assert_eq!(rep.seq_end, 5_032);
        assert_eq!(rep.summary.signal, Some("SIGBUS"));
        assert_eq!(rep.summary.rip, Some(0x800055500));
        assert!(rep.text_str().contains("[MARK] pre_crash_input"));
    }

    #[test]
    fn tools_catalog_has_all_ten_unified_tools() {
        for name in [
            "ps5_log_status",
            "ps5_log_tail",
            "ps5_log_search",
            "ps5_log_mark",
            "ps5_log_clear",
            "ps5_crash_status",
            "ps5_crash_list_reports",
            "ps5_crash_read_report",
            "ps5_crash_klog_tail",
            "ps5_crash_extract_addresses",
        ] {
            assert!(MCP_TOOLS_JSON.contains(name), "missing tool {name}");
        }
    }
}
