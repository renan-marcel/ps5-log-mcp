# Changelog

## v0.2.0 — Unified `/dev/klog` Owner & Real-Time Crash Detector

### Added
- **`ps5-crash-parse` (`#![no_std]` crate):** Reusable crash parser (signals, registers `rip`/`rsp`/`rbp`/`fault_addr`, module/load_base detection, ASLR rebase, safe `report_id` guardrails blocking `..` and `pin.txt`) and streaming `CrashDetector` state machine.
- **Single-owner `/dev/klog` fan-out (`KlogPipeline`):** Every drained line and `[MARK]` is dispatched in order to BOTH `LogRing` (256 lines) and `CrashDetector` (independent 32-line pre-ring + 16-slot FIFO crash report table in BSS) so crashes are never lost even when `LogRing` wraps thousands of times.
- **All 5 `ps5_crash_*` MCP tools unified on `:9100`:** `ps5_crash_status`, `ps5_crash_list_reports`, `ps5_crash_read_report`, `ps5_crash_klog_tail` (served directly from `LogRing`), and `ps5_crash_extract_addresses`.
- **Web UI "Crashes" tab** on `http://IP_DO_PS5:9100/` alongside Live Logs.
- **Explicit truncation reporting (`truncated: true`)** on both overlong log lines (> `160 B`) and report buffers (> `10 KiB`).
- **Optional `--persist-crashes <dir>`** flag for atomic disk persistence (zero SSD writes by default) and `--klog-probe` diagnostic mode.
- **Documentation:** `docs/klog-findings.md` (FW 13.60 Phase 0 proof of `EBUSY`) and `docs/MIGRATION.md` (`:9098 -> :9100`).

### BSS Memory Budget (`static mut APP`, zero heap)
- `v0.1.0`: ~46.3 KiB (`LogRing` only)
- `v0.2.0`: ~220.0 KiB (`LogRing` ~46.5 KiB + `CrashDetector` pre-ring ~5.8 KiB + 16 × ~10.5 KiB FIFO crash reports ~167.5 KiB)

## v0.1.0
- Initial `#![no_std]` Rust `/dev/klog` MCP Streamable HTTP server (`ps5-logd.elf`, `:9100`).
