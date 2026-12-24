//! Reusable `#![no_std]` PS5 crash parser, `CrashDetector` state machine,
//! ASLR rebase helpers, and safe `report_id` validation.
//!
//! Zero heap allocation: all pre-context lines and captured crash reports live
//! in fixed-size structs suitable for static BSS placement on PS5.
#![cfg_attr(not(feature = "std"), no_std)]

use core::fmt::Write;
use ps5_mcp_core::buf::{write_json_escaped, StackBuf};

pub const MAX_LINE_LEN: usize = 160;
pub const MAX_EXTRACTED_ADDRS: usize = 32;
pub const CRASH_PRE_CAP: usize = 32;
pub const CRASH_DEFAULT_PRE_LINES: usize = 32;
pub const CRASH_DEFAULT_POST_LINES: usize = 32;
pub const CRASH_MAX_REPORTS: usize = 16;
pub const MAX_REPORT_TEXT_BYTES: usize = 10_240;

pub fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if nb.len() > hb.len() {
        return false;
    }
    for i in 0..=(hb.len() - nb.len()) {
        let mut matched = true;
        for j in 0..nb.len() {
            if !hb[i + j].eq_ignore_ascii_case(&nb[j]) {
                matched = false;
                break;
            }
        }
        if matched {
            return true;
        }
    }
    false
}

fn eq_ascii_ci(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).all(|(x, y)| x.eq_ignore_ascii_case(&y))
}

/// Subtract ASLR `load_base` from a live address safely.
pub const fn rebase_address(live_addr: u64, load_base: u64) -> Option<u64> {
    if live_addr >= load_base {
        Some(live_addr - load_base)
    } else {
        None
    }
}

/// Parse an optional `0x` hex string into `u64`.
pub fn parse_hex_u64(s: &str) -> Option<u64> {
    let t = s.trim();
    let hex = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    if hex.is_empty() || hex.len() > 16 {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

/// Validate a report identifier strictly against path traversal and secret files.
///
/// Accepts:
/// - In-memory captured klog crash reports: `klog/crash_<id>`
/// - On-disk files inside allowed roots: `<root>/<filename>` where `root` is one of
///   `crash`, `temp`, `local`, `launcher` (explicitly rejecting `pin.txt` and hidden files).
pub fn is_safe_report_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 96 {
        return false;
    }
    let Some((root, file)) = id.split_once('/') else {
        return false;
    };
    if root.is_empty() || file.is_empty() || file.contains('/') || file.contains('\\') {
        return false;
    }
    if file.starts_with('.') || file.contains("..") || eq_ascii_ci(file, "pin.txt") {
        return false;
    }
    if root == "klog" {
        return parse_klog_report_id(id).is_some();
    }
    let root_ok = matches!(root, "crash" | "temp" | "local" | "launcher");
    let file_ok = file
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    root_ok && file_ok
}

/// Parse an in-memory klog crash report ID like `"klog/crash_1"` or `"klog/crash_0001"`.
pub fn parse_klog_report_id(id: &str) -> Option<u64> {
    let rest = id.strip_prefix("klog/crash_")?;
    if rest.is_empty() || rest.len() > 20 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u64>().ok()
}

/// Extracted fault summary from crash text or klog output (zero heap).
#[derive(Debug, Clone, Copy)]
pub struct CrashSummary {
    pub signal: Option<&'static str>,
    pub has_panic: bool,
    pub addrs: [u64; MAX_EXTRACTED_ADDRS],
    pub addr_count: usize,
    pub rip: Option<u64>,
    pub rsp: Option<u64>,
    pub rbp: Option<u64>,
    pub fault_addr: Option<u64>,
    pub detected_load_base: Option<u64>,
}

impl Default for CrashSummary {
    fn default() -> Self {
        Self::new()
    }
}

impl CrashSummary {
    pub const fn new() -> Self {
        Self {
            signal: None,
            has_panic: false,
            addrs: [0; MAX_EXTRACTED_ADDRS],
            addr_count: 0,
            rip: None,
            rsp: None,
            rbp: None,
            fault_addr: None,
            detected_load_base: None,
        }
    }

    fn push_addr(&mut self, v: u64) {
        if self.addrs[..self.addr_count].contains(&v) {
            return;
        }
        if self.addr_count < MAX_EXTRACTED_ADDRS {
            self.addrs[self.addr_count] = v;
            self.addr_count += 1;
        }
    }

    pub fn addresses(&self) -> &[u64] {
        &self.addrs[..self.addr_count]
    }

    /// Incrementally feed a single line into this summary.
    pub fn ingest_line(&mut self, text: &str) {
        if self.signal.is_none() {
            for sig in ["SIGSEGV", "SIGBUS", "SIGABRT", "SIGILL", "SIGFPE", "SIGTRAP"] {
                if text.contains(sig) {
                    self.signal = Some(sig);
                    break;
                }
            }
        }
        if contains_ascii_ci(text, "panic") || contains_ascii_ci(text, "panicked") {
            self.has_panic = true;
        }

        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i + 2 < bytes.len() {
            if bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                let start = i + 2;
                let mut end = start;
                while end < bytes.len() && bytes[end].is_ascii_hexdigit() && (end - start) < 16 {
                    end += 1;
                }
                let digits = end - start;
                if digits >= 6 {
                    if let Ok(hex_str) = core::str::from_utf8(&bytes[start..end]) {
                        if let Ok(val) = u64::from_str_radix(hex_str, 16) {
                            let look_start = i.saturating_sub(18);
                            let ctx = core::str::from_utf8(&bytes[look_start..i]).unwrap_or("");
                            if contains_ascii_ci(ctx, "load_base") || contains_ascii_ci(ctx, "base=")
                            {
                                self.detected_load_base.get_or_insert(val);
                            } else if contains_ascii_ci(ctx, "rip") || contains_ascii_ci(ctx, "pc=")
                            {
                                self.rip.get_or_insert(val);
                            } else if contains_ascii_ci(ctx, "rsp") {
                                self.rsp.get_or_insert(val);
                            } else if contains_ascii_ci(ctx, "rbp") {
                                self.rbp.get_or_insert(val);
                            } else if contains_ascii_ci(ctx, "cr2")
                                || contains_ascii_ci(ctx, "fault")
                                || contains_ascii_ci(ctx, "addr=")
                            {
                                self.fault_addr.get_or_insert(val);
                            }
                            if val >= 0x10000 {
                                self.push_addr(val);
                            }
                        }
                    }
                }
                i = end;
            } else {
                i += 1;
            }
        }
    }

    pub fn write_json<const N: usize>(&self, load_base_override: u64, out: &mut StackBuf<N>) {
        let effective_base = if load_base_override > 0 {
            load_base_override
        } else {
            self.detected_load_base.unwrap_or(0)
        };

        let _ = out.write_str("{\"ok\":true,\"signal\":");
        match self.signal {
            Some(sig) => {
                let _ = out.write_str("\"");
                write_json_escaped(out, sig);
                let _ = out.write_str("\"");
            }
            None => {
                let _ = out.write_str("null");
            }
        }
        let _ = write!(
            out,
            ",\"has_panic\":{},\"load_base\":\"0x{:x}\"",
            self.has_panic, effective_base
        );

        write_opt_hex_field(out, "rip", self.rip);
        write_opt_hex_field(out, "rsp", self.rsp);
        write_opt_hex_field(out, "rbp", self.rbp);
        write_opt_hex_field(out, "fault_addr", self.fault_addr);

        let _ = write!(out, ",\"address_count\":{},\"addresses\":[", self.addr_count);
        for (idx, &addr) in self.addresses().iter().enumerate() {
            if idx > 0 {
                let _ = out.write_str(",");
            }
            let _ = write!(out, "{{\"live\":\"0x{:016x}\"", addr);
            if effective_base > 0 {
                if let Some(off) = rebase_address(addr, effective_base) {
                    let _ = write!(out, ",\"offset\":\"0x{:x}\"", off);
                } else {
                    let _ = out.write_str(",\"offset\":null");
                }
            }
            let _ = out.write_str("}");
        }
        let _ = out.write_str("]}");
    }
}

fn write_opt_hex_field<const N: usize>(out: &mut StackBuf<N>, key: &str, val: Option<u64>) {
    let _ = write!(out, ",\"{}\":", key);
    match val {
        Some(v) => {
            let _ = write!(out, "\"0x{:016x}\"", v);
        }
        None => {
            let _ = out.write_str("null");
        }
    }
}

/// Parse full crash log / backtrace text into a structured `CrashSummary` (zero heap).
pub fn extract_crash_summary(text: &str) -> CrashSummary {
    let mut s = CrashSummary::new();
    for line in text.lines() {
        s.ingest_line(line);
    }
    s
}

/// Detect whether a single klog line should trigger a new crash capture.
/// Synthetic `[MARK]` lines never trigger false positives.
pub fn detect_crash_trigger(line: &str) -> Option<&'static str> {
    if line.starts_with("[MARK]") {
        return None;
    }
    for sig in ["SIGSEGV", "SIGBUS", "SIGABRT", "SIGILL", "SIGFPE", "SIGTRAP"] {
        if line.contains(sig) {
            return Some(sig);
        }
    }
    if contains_ascii_ci(line, "panicked at")
        || contains_ascii_ci(line, "kernel panic")
        || contains_ascii_ci(line, "panic:")
        || contains_ascii_ci(line, "fatal signal")
        || contains_ascii_ci(line, "coredump")
    {
        return Some("PANIC");
    }
    None
}

/// Extract a likely module/process name from a klog line (e.g. `[eboot.bin]` or `in app.elf`).
fn extract_module_name(line: &str) -> Option<&str> {
    // Pattern 1: "[module_name]" bracket tag (skip "[MARK]")
    let mut rest = line;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        if let Some(close) = after.find(']') {
            let cand = &after[..close];
            if !cand.is_empty()
                && cand.len() <= 47
                && cand != "MARK"
                && !cand.bytes().all(|b| b.is_ascii_digit())
            {
                return Some(cand);
            }
            rest = &after[close + 1..];
        } else {
            break;
        }
    }
    // Pattern 2: token ending in .elf / .bin / .sprx
    line.split(|c: char| c.is_ascii_whitespace() || matches!(c, '(' | ')' | ',' | ':'))
        .find(|&tok| {
            tok.len() >= 5
                && tok.len() <= 47
                && (tok.ends_with(".elf") || tok.ends_with(".bin") || tok.ends_with(".sprx"))
        })
}

#[derive(Clone, Copy)]
struct PreLine {
    seq: u64,
    ts_ms: u64,
    len: u16,
    truncated: bool,
    text: [u8; MAX_LINE_LEN],
}

impl PreLine {
    const fn empty() -> Self {
        Self {
            seq: 0,
            ts_ms: 0,
            len: 0,
            truncated: false,
            text: [0; MAX_LINE_LEN],
        }
    }
}

/// Single captured crash report stored in fixed BSS (zero heap).
#[derive(Clone, Copy)]
pub struct CapturedCrash {
    pub id: u64,
    pub seq_start: u64,
    pub trigger_seq: u64,
    pub seq_end: u64,
    pub ts_ms: u64,
    pub line_count: u16,
    pub text_len: u16,
    pub truncated: bool,
    pub complete: bool,
    pub summary: CrashSummary,
    pub module_len: u8,
    pub module_name: [u8; 48],
    pub text: [u8; MAX_REPORT_TEXT_BYTES],
}

impl CapturedCrash {
    pub const fn empty() -> Self {
        Self {
            id: 0,
            seq_start: 0,
            trigger_seq: 0,
            seq_end: 0,
            ts_ms: 0,
            line_count: 0,
            text_len: 0,
            truncated: false,
            complete: false,
            summary: CrashSummary::new(),
            module_len: 0,
            module_name: [0; 48],
            text: [0; MAX_REPORT_TEXT_BYTES],
        }
    }

    pub fn text_str(&self) -> &str {
        core::str::from_utf8(&self.text[..self.text_len as usize]).unwrap_or("")
    }

    pub fn module_str(&self) -> &str {
        core::str::from_utf8(&self.module_name[..self.module_len as usize]).unwrap_or("")
    }

    fn set_module_if_empty(&mut self, name: &str) {
        if self.module_len > 0 || name.is_empty() {
            return;
        }
        let n = name.len().min(self.module_name.len());
        self.module_name[..n].copy_from_slice(&name.as_bytes()[..n]);
        self.module_len = n as u8;
    }

    fn append_line(&mut self, seq: u64, line: &str, line_truncated: bool, analyze: bool) {
        if self.seq_start == 0 {
            self.seq_start = seq;
        }
        self.seq_end = seq;
        self.line_count = self.line_count.saturating_add(1);
        if line_truncated {
            self.truncated = true;
        }
        if analyze {
            self.summary.ingest_line(line);
            if let Some(m) = extract_module_name(line) {
                self.set_module_if_empty(m);
            }
        }

        let cur = self.text_len as usize;
        let bytes = line.as_bytes();
        let needed = bytes.len() + 1; // + '\n'
        if cur + needed > MAX_REPORT_TEXT_BYTES {
            // Write as much as fits and explicitly flag truncation.
            let avail = MAX_REPORT_TEXT_BYTES.saturating_sub(cur);
            if avail > 1 {
                let take = avail - 1;
                self.text[cur..cur + take].copy_from_slice(&bytes[..take]);
                self.text[cur + take] = b'\n';
                self.text_len = (cur + take + 1) as u16;
            }
            self.truncated = true;
        } else {
            self.text[cur..cur + bytes.len()].copy_from_slice(bytes);
            self.text[cur + bytes.len()] = b'\n';
            self.text_len = (cur + needed) as u16;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DetectorState {
    Idle,
    Capturing { slot: usize, remaining_post: usize },
}

/// Real-time streaming crash detector state machine.
///
/// Consumes EVERY drained `/dev/klog` line directly (never reads from `LogRing`),
/// maintaining its own independent pre-context ring and a 16-slot FIFO report table
/// in fixed BSS memory.
pub struct CrashDetector {
    pre_ring: [PreLine; CRASH_PRE_CAP],
    pre_head: usize,
    pre_count: usize,
    pre_window: usize,
    post_window: usize,
    custom_windows: bool,
    reports: [CapturedCrash; CRASH_MAX_REPORTS],
    report_head: usize,
    report_count: usize,
    last_report_id: u64,
    total_detected: u64,
    state: DetectorState,
}

impl Default for CrashDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl CrashDetector {
    /// All-zero const constructor so `static mut APP` lands strictly in `.bss` (NOBITS).
    pub const fn new() -> Self {
        Self {
            pre_ring: [PreLine::empty(); CRASH_PRE_CAP],
            pre_head: 0,
            pre_count: 0,
            pre_window: 0,
            post_window: 0,
            custom_windows: false,
            reports: [CapturedCrash::empty(); CRASH_MAX_REPORTS],
            report_head: 0,
            report_count: 0,
            last_report_id: 0,
            total_detected: 0,
            state: DetectorState::Idle,
        }
    }

    pub const fn with_windows(pre_lines: usize, post_lines: usize) -> Self {
        let clamped_pre = if pre_lines > CRASH_PRE_CAP {
            CRASH_PRE_CAP
        } else {
            pre_lines
        };
        Self {
            pre_ring: [PreLine::empty(); CRASH_PRE_CAP],
            pre_head: 0,
            pre_count: 0,
            pre_window: clamped_pre,
            post_window: post_lines,
            custom_windows: true,
            reports: [CapturedCrash::empty(); CRASH_MAX_REPORTS],
            report_head: 0,
            report_count: 0,
            last_report_id: 0,
            total_detected: 0,
            state: DetectorState::Idle,
        }
    }

    #[inline]
    fn effective_pre_window(&self) -> usize {
        if self.custom_windows {
            self.pre_window
        } else {
            CRASH_DEFAULT_PRE_LINES
        }
    }

    #[inline]
    fn effective_post_window(&self) -> usize {
        if self.custom_windows {
            self.post_window
        } else {
            CRASH_DEFAULT_POST_LINES
        }
    }

    fn push_pre(&mut self, seq: u64, ts_ms: u64, line: &str, truncated: bool) {
        let mut p = PreLine::empty();
        p.seq = seq;
        p.ts_ms = ts_ms;
        p.truncated = truncated;
        let bytes = line.as_bytes();
        let n = bytes.len().min(MAX_LINE_LEN);
        p.text[..n].copy_from_slice(&bytes[..n]);
        p.len = n as u16;
        if bytes.len() > MAX_LINE_LEN {
            p.truncated = true;
        }
        self.pre_ring[self.pre_head] = p;
        self.pre_head = (self.pre_head + 1) % CRASH_PRE_CAP;
        if self.pre_count < CRASH_PRE_CAP {
            self.pre_count += 1;
        }
    }

    fn get_pre(&self, idx: usize) -> Option<&PreLine> {
        if idx >= self.pre_count {
            return None;
        }
        let start = if self.pre_count == CRASH_PRE_CAP {
            self.pre_head
        } else {
            0
        };
        Some(&self.pre_ring[(start + idx) % CRASH_PRE_CAP])
    }

    /// Feed a single line (including `[MARK]` lines) directly from the klog drainer.
    ///
    /// Returns `Some(report_id)` whenever a crash report finishes its post-context window
    /// (useful for optional `--persist-crashes` atomic flush).
    pub fn on_line(
        &mut self,
        seq: u64,
        ts_ms: u64,
        line: &str,
        line_truncated: bool,
    ) -> Option<u64> {
        let mut completed_id: Option<u64> = None;

        match self.state {
            DetectorState::Idle => {
                if let Some(trigger_sig) = detect_crash_trigger(line) {
                    let slot = self.report_head;
                    self.report_head = (self.report_head + 1) % CRASH_MAX_REPORTS;
                    if self.report_count < CRASH_MAX_REPORTS {
                        self.report_count += 1;
                    }
                    self.last_report_id = self.last_report_id.saturating_add(1);
                    let id = self.last_report_id;
                    self.total_detected = self.total_detected.saturating_add(1);

                    let mut rep = CapturedCrash::empty();
                    rep.id = id;
                    rep.trigger_seq = seq;
                    rep.ts_ms = ts_ms;
                    if trigger_sig == "PANIC" {
                        rep.summary.has_panic = true;
                    } else {
                        rep.summary.signal = Some(trigger_sig);
                    }

                    // Copy up to `pre_window` lines of pre-context from our independent ring.
                    let pre_take = self.pre_count.min(self.effective_pre_window());
                    let pre_start = self.pre_count.saturating_sub(pre_take);
                    for i in pre_start..self.pre_count {
                        if let Some(pl) = self.get_pre(i) {
                            let mut tmp = [0u8; MAX_LINE_LEN];
                            let n = pl.len as usize;
                            tmp[..n].copy_from_slice(&pl.text[..n]);
                            let pseq = pl.seq;
                            let ptrunc = pl.truncated;
                            if let Ok(s) = core::str::from_utf8(&tmp[..n]) {
                                rep.append_line(pseq, s, ptrunc, false);
                            }
                        }
                    }

                    // Append the triggering line itself (and analyze it for signal/module/regs).
                    rep.append_line(seq, line, line_truncated, true);
                    let post_win = self.effective_post_window();
                    if post_win == 0 {
                        rep.complete = true;
                        completed_id = Some(id);
                    } else {
                        self.state = DetectorState::Capturing {
                            slot,
                            remaining_post: post_win,
                        };
                    }
                    self.reports[slot] = rep;
                }
            }
            DetectorState::Capturing {
                slot,
                remaining_post,
            } => {
                let is_end_marker = contains_ascii_ci(line, "--- end crash ---")
                    || contains_ascii_ci(line, "end of backtrace");
                self.reports[slot].append_line(seq, line, line_truncated, true);
                if remaining_post <= 1 || is_end_marker {
                    self.reports[slot].complete = true;
                    completed_id = Some(self.reports[slot].id);
                    self.state = DetectorState::Idle;
                } else {
                    self.state = DetectorState::Capturing {
                        slot,
                        remaining_post: remaining_post - 1,
                    };
                }
            }
        }

        // Always update our own pre-context ring for subsequent crashes.
        self.push_pre(seq, ts_ms, line, line_truncated);
        completed_id
    }

    pub fn report_count(&self) -> usize {
        self.report_count
    }

    pub fn total_detected(&self) -> u64 {
        self.total_detected
    }

    pub fn is_capturing(&self) -> bool {
        matches!(self.state, DetectorState::Capturing { .. })
    }

    /// Iterate reports newest-first (`idx = 0` is the newest captured crash).
    pub fn get_newest(&self, idx: usize) -> Option<&CapturedCrash> {
        if idx >= self.report_count {
            return None;
        }
        let newest = (self.report_head + CRASH_MAX_REPORTS - 1) % CRASH_MAX_REPORTS;
        let slot = (newest + CRASH_MAX_REPORTS - idx) % CRASH_MAX_REPORTS;
        Some(&self.reports[slot])
    }

    /// Lookup a captured crash report by its numeric ID.
    pub fn find_by_id(&self, id: u64) -> Option<&CapturedCrash> {
        for idx in 0..self.report_count {
            if let Some(r) = self.get_newest(idx) {
                if r.id == id {
                    return Some(r);
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_sigsegv_sigbus_and_panic_fixtures() {
        let sigsegv = "[eboot.bin] Fatal signal SIGSEGV (11) fault_addr=0x0000000000000018 load_base=0x0000000800000000\n\
                       rip=0x00000008000412a0 rsp=0x00000007ffbfe100 rbp=0x00000007ffbfe140\n\
                       #0 0x00000008000412a0\n\
                       #1 0x0000000800012340";
        let s = extract_crash_summary(sigsegv);
        assert_eq!(s.signal, Some("SIGSEGV"));
        assert_eq!(s.rip, Some(0x8000412a0));
        assert_eq!(s.rsp, Some(0x7ffbfe100));
        assert_eq!(s.rbp, Some(0x7ffbfe140));
        assert_eq!(s.fault_addr, Some(0x18));
        assert_eq!(s.detected_load_base, Some(0x800000000));

        let mut json = StackBuf::<1024>::new();
        s.write_json(0, &mut json);
        assert!(json.as_str().contains("\"offset\":\"0x412a0\""));
        assert!(json.as_str().contains("\"offset\":\"0x12340\""));

        let sigbus = "[radv.sprx] SIGBUS at pc=0x0000000900022200";
        let sb = extract_crash_summary(sigbus);
        assert_eq!(sb.signal, Some("SIGBUS"));
        assert_eq!(sb.rip, Some(0x900022200));

        let panic = "thread 'main' panicked at src/render.rs:128: unwrap failed";
        assert_eq!(detect_crash_trigger(panic), Some("PANIC"));
        assert!(extract_crash_summary(panic).has_panic);
    }

    #[test]
    fn detector_captures_pre_post_context_marks_and_survives_10k_lines() {
        let mut det = CrashDetector::with_windows(32, 32);

        // Emit 5,000 lines BEFORE the crash (exceeds 256-line LogRing ~20x)
        for seq in 1..=5_000u64 {
            if seq == 4_990 {
                det.on_line(seq, seq * 10, "[MARK] before_boss_fight", false);
            } else {
                det.on_line(seq, seq * 10, "[Game] normal frame log line", false);
            }
        }

        // Crash at seq 5001 with registers in following lines
        det.on_line(
            5_001,
            50_010,
            "[eboot.bin] SIGSEGV fault_addr=0x0000000000000000 load_base=0x0000000800000000",
            false,
        );
        det.on_line(
            5_002,
            50_020,
            "rip=0x00000008000412a0 rsp=0x00000007ffbfe100 rbp=0x00000007ffbfe140",
            false,
        );
        det.on_line(5_003, 50_030, "#0 0x00000008000412a0", false);
        det.on_line(5_004, 50_040, "[MARK] after_crash_screenshot", false);

        // Emit 5,000 more lines AFTER the crash
        for seq in 5_005..=10_000u64 {
            det.on_line(seq, seq * 10, "[Game] post-crash noise line", false);
        }

        assert_eq!(det.report_count(), 1);
        let rep = det.get_newest(0).unwrap();
        assert!(rep.complete);
        assert_eq!(rep.trigger_seq, 5_001);
        assert_eq!(rep.seq_start, 4_969); // 32 pre lines before 5001
        assert_eq!(rep.seq_end, 5_033); // 32 post lines after 5001
        assert_eq!(rep.summary.signal, Some("SIGSEGV"));
        assert_eq!(rep.summary.rip, Some(0x8000412a0));
        assert_eq!(rep.module_str(), "eboot.bin");
        assert!(rep.text_str().contains("[MARK] before_boss_fight"));
        assert!(rep.text_str().contains("[MARK] after_crash_screenshot"));
        assert!(!rep.truncated);
    }

    #[test]
    fn detector_fifo_eviction_and_explicit_truncation_flag() {
        let mut det = CrashDetector::with_windows(2, 1);
        for i in 1..=20u64 {
            let seq = i * 10;
            det.on_line(seq, seq, "[app.elf] SIGSEGV rip=0x0000000800001000", i == 20);
            det.on_line(seq + 1, seq + 1, "post line", false);
        }
        assert_eq!(det.total_detected(), 20);
        assert_eq!(det.report_count(), CRASH_MAX_REPORTS);
        // Oldest retained should be id 5 (20 - 16 + 1), newest id 20
        assert_eq!(det.get_newest(0).unwrap().id, 20);
        assert!(det.get_newest(0).unwrap().truncated);
        assert!(det.find_by_id(4).is_none());
        assert!(det.find_by_id(5).is_some());
    }

    #[test]
    fn report_id_blocks_traversal_and_pin_txt() {
        assert!(is_safe_report_id("klog/crash_1"));
        assert!(is_safe_report_id("crash/dump_01.txt"));
        assert!(!is_safe_report_id("local/pin.txt"));
        assert!(!is_safe_report_id("launcher/PIN.TXT"));
        assert!(!is_safe_report_id("crash/../etc/passwd"));
        assert!(!is_safe_report_id("klog/not_a_number"));
    }
}
