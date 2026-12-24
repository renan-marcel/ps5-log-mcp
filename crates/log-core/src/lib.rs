//! Shared `#![no_std]` structured log ring buffer, severity classifier, and
//! incremental cursor engine for `ps5-log-mcp`.
//!
//! Zero heap allocation and zero SSD writes: stores the latest 256 log lines
//! in a fixed BSS/struct circular buffer with monotonic sequence numbers.
#![cfg_attr(not(feature = "std"), no_std)]

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_PORT: u16 = 9100;
pub const RING_CAP: usize = 256;
pub const MAX_LINE_LEN: usize = 160;

pub const MCP_INSTRUCTIONS: &str = "Native no_std Rust PS5 Real-Time Log Stream MCP Server running directly on the PS5 (Streamable HTTP, ps5-mcp-core). Captures /dev/klog in non-blocking mode into an in-memory 256-line circular ring buffer (zero SSD writes) with monotonic sequence cursors (since_seq) so agents can tail incrementally without flooding context. Use ps5_log_mark to inject timeline markers before/after tests or inputs.";

pub const MCP_TOOLS_JSON: &str = r#"[
{"name":"ps5_log_status","description":"Reports PS5 firmware, ps5-logd version, /dev/klog availability, ring buffer depth, sequence cursor range (oldest_seq..latest_seq), and severity counts.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","properties":{}}},
{"name":"ps5_log_tail","description":"Returns structured log entries from the in-memory ring buffer. Pass since_seq from the previous call to read only new lines incrementally, with optional filter and minimum severity level.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false},"inputSchema":{"type":"object","properties":{"limit":{"type":"integer","default":40,"minimum":1,"maximum":128},"since_seq":{"type":"integer","default":0,"minimum":0,"description":"Return only entries with seq > since_seq."},"filter":{"type":"string","default":"","description":"Optional case-insensitive substring filter."},"level":{"type":"string","enum":["","debug","info","warn","error","mark"],"default":"","description":"Optional severity filter (returns this level or higher, or exact 'mark')."}}}},
{"name":"ps5_log_search","description":"Searches all buffered log entries for a case-insensitive substring and optional severity filter.","annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"inputSchema":{"type":"object","required":["query"],"properties":{"query":{"type":"string","description":"Case-insensitive search substring."},"level":{"type":"string","enum":["","debug","info","warn","error","mark"],"default":""},"limit":{"type":"integer","default":32,"minimum":1,"maximum":128}}}},
{"name":"ps5_log_mark","description":"Injects a synthetic timeline marker entry ([MARK] <label>) into the ring buffer to correlate logs with screenshots, inputs, or test steps.","annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false},"inputSchema":{"type":"object","required":["label"],"properties":{"label":{"type":"string","description":"Short marker label (e.g. before_render_pass)."}}}},
{"name":"ps5_log_clear","description":"Clears the in-memory log ring buffer while preserving the monotonic sequence counter.","annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":false,"openWorldHint":false},"inputSchema":{"type":"object","properties":{}}}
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
    pub len: u16,
    pub text: [u8; MAX_LINE_LEN],
}

impl LogEntry {
    pub const fn empty() -> Self {
        Self {
            seq: 0,
            ts_ms: 0,
            level: LogLevel::Info,
            len: 0,
            text: [0; MAX_LINE_LEN],
        }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.text[..self.len as usize]).unwrap_or("")
    }
}

pub fn contains_ascii_ci(hay: &str, needle: &str) -> bool {
    let hb = hay.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if nb.len() > hb.len() {
        return false;
    }
    for i in 0..=(hb.len() - nb.len()) {
        let mut ok = true;
        for j in 0..nb.len() {
            if !hb[i + j].eq_ignore_ascii_case(&nb[j]) {
                ok = false;
                break;
            }
        }
        if ok {
            return true;
        }
    }
    false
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

/// Fixed-capacity in-memory circular log ring buffer (zero heap).
pub struct LogRing {
    entries: [LogEntry; RING_CAP],
    head: usize,
    count: usize,
    next_seq: u64,
    total_ingested: u64,
    error_count: u64,
    warn_count: u64,
    partial: [u8; MAX_LINE_LEN],
    partial_len: usize,
}

impl Default for LogRing {
    fn default() -> Self {
        Self::new()
    }
}

impl LogRing {
    pub const fn new() -> Self {
        Self {
            entries: [LogEntry::empty(); RING_CAP],
            head: 0,
            count: 0,
            next_seq: 1,
            total_ingested: 0,
            error_count: 0,
            warn_count: 0,
            partial: [0; MAX_LINE_LEN],
            partial_len: 0,
        }
    }

    pub fn push_line(&mut self, ts_ms: u64, level_override: Option<LogLevel>, line: &str) -> u64 {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return self.latest_seq();
        }
        let level = level_override.unwrap_or_else(|| classify_line(trimmed));
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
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
        seq
    }

    /// Feed a raw byte chunk from `/dev/klog`, splitting on `\n` and retaining
    /// any incomplete trailing line until the next chunk arrives.
    pub fn ingest_chunk(&mut self, ts_ms: u64, chunk: &[u8]) {
        for &b in chunk {
            if b == b'\n' {
                if self.partial_len > 0 {
                    let mut tmp = [0u8; MAX_LINE_LEN];
                    let n = self.partial_len;
                    tmp[..n].copy_from_slice(&self.partial[..n]);
                    self.partial_len = 0;
                    if let Ok(s) = core::str::from_utf8(&tmp[..n]) {
                        self.push_line(ts_ms, None, s);
                    }
                }
            } else if b != b'\r' && self.partial_len < MAX_LINE_LEN {
                self.partial[self.partial_len] = if (0x20..=0x7E).contains(&b) || b == b'\t' {
                    b
                } else {
                    b'.'
                };
                self.partial_len += 1;
            }
        }
    }

    /// Flush any pending partial line into the ring buffer.
    pub fn flush_partial(&mut self, ts_ms: u64) {
        if self.partial_len > 0 {
            let mut tmp = [0u8; MAX_LINE_LEN];
            let n = self.partial_len;
            tmp[..n].copy_from_slice(&self.partial[..n]);
            self.partial_len = 0;
            if let Ok(s) = core::str::from_utf8(&tmp[..n]) {
                self.push_line(ts_ms, None, s);
            }
        }
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.count = 0;
        self.partial_len = 0;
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
        self.next_seq.saturating_sub(1)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_splits_chunks_classifies_and_wraps() {
        let mut ring = LogRing::new();
        ring.ingest_chunk(100, b"[Vulkan] 60.0 fps\n[App] WARN: frame spike\n[Kern] SIGSEG");
        ring.ingest_chunk(200, b"V at 0x80001000\n");

        assert_eq!(ring.len(), 3);
        assert_eq!(ring.get(0).unwrap().level, LogLevel::Info);
        assert_eq!(ring.get(1).unwrap().level, LogLevel::Warn);
        assert_eq!(ring.get(2).unwrap().level, LogLevel::Error);
        assert_eq!(ring.error_count(), 1);
        assert_eq!(ring.warn_count(), 1);

        // Overflow ring capacity to verify wraparound
        for i in 0..300u64 {
            ring.push_line(1000 + i, None, "tick line");
        }
        assert_eq!(ring.len(), RING_CAP);
        assert_eq!(ring.latest_seq(), 303);
        assert_eq!(ring.oldest_seq(), 303 - (RING_CAP as u64) + 1);
    }

    #[test]
    fn tools_catalog_has_five_tools() {
        for name in [
            "ps5_log_status",
            "ps5_log_tail",
            "ps5_log_search",
            "ps5_log_mark",
            "ps5_log_clear",
        ] {
            assert!(MCP_TOOLS_JSON.contains(name), "missing tool {name}");
        }
    }
}
