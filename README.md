# ps5-log-mcp

**Unified Native `#![no_std]` Rust PS5 `/dev/klog` & Crash Triage MCP Server (`ps5-logd.elf`)** for the [PS5 MCP Suite](https://renan-marcel.github.io/ps5-mcp-suite/).

Single owner of `/dev/klog` on PS5 (see [`docs/klog-findings.md`](docs/klog-findings.md)): drains `/dev/klog` in strictly non-blocking mode and fans every line out in order to **both**:
1. **`LogRing`** — 256-line circular buffer in BSS (`ps5_log_*` tools, incremental `since_seq` cursors, severity classification).
2. **`CrashDetector`** — real-time state machine with its own 32-line pre-context ring and 16-slot FIFO crash report table in BSS (`ps5_crash_*` tools, `SIGSEGV`/`SIGBUS`/`panic` capture with 32 pre + 32 post lines and `[MARK]` correlation, never losing crashes even when `LogRing` wraps).

Zero heap allocation and zero SSD writes by default (optional `--persist-crashes <dir>` for atomic crash persistence). Serves **MCP Streamable HTTP (`2025-03-26`)** on port `9100` and a tabbed **Live Logs + Crashes Web UI** at `http://IP_DO_PS5:9100/`.

## BSS Memory Budget (Zero Heap)

| Structure | Size in BSS |
| :--- | ---: |
| `LogRing` (`256 × 184 B` + counters) | ~46.5 KiB |
| `CrashDetector::pre_ring` (`32 × 184 B`) | ~5.8 KiB |
| `CrashDetector::reports` (`16 × ~10.5 KiB` FIFO, 10 KiB text/report) | ~167.5 KiB |
| **Total `static mut APP`** | **~220.0 KiB** |

## MCP Tools (10 — Logs + Crashes on `:9100`)

| Tool | Description |
| :--- | :--- |
| `ps5_log_status` | Firmware, version, `/dev/klog` status, buffer depth, cursor range, severity & crash counts. |
| `ps5_log_tail` | Structured incremental tail (`since_seq`, `limit`, `filter`, minimum `level`). |
| `ps5_log_search` | Case-insensitive search across all buffered entries with optional severity filter. |
| `ps5_log_mark` | Inject a `[MARK] <label>` timeline marker into **both** `LogRing` and `CrashDetector`. |
| `ps5_log_clear` | Clear `LogRing` while preserving monotonic sequence numbers and captured crashes. |
| `ps5_crash_status` | Crash triage status, `/dev/klog` ownership, in-memory + on-disk report counts. |
| `ps5_crash_list_reports` | List in-memory klog crashes (`klog/crash_<id>`) and on-disk dumps, newest first. |
| `ps5_crash_read_report` | Read bounded slice of a crash report (compatible with host `ps5-crash-symbolizer`). |
| `ps5_crash_klog_tail` | View latest `/dev/klog` lines directly from `LogRing` (zero extra `/dev/klog` opens). |
| `ps5_crash_extract_addresses` | Extract fault signal, registers (`rip`/`rsp`/`rbp`/`fault_addr`), and ASLR-rebased offsets. |

## Quick Start

```bash
# Claude Code (replace IP_DO_PS5 and SEU_PIN)
claude mcp add --transport http ps5-log http://IP_DO_PS5:9100/mcp \
  --header "Authorization: Bearer SEU_PIN"
```

Migrating from legacy `ps5-crashd` (`:9098`)? See [`docs/MIGRATION.md`](docs/MIGRATION.md).

## CLI Flags (PS5)

- `--port <N>` — Override port (default `9100`)
- `--quiet` / `-q` — Suppress startup TV toast
- `--persist-crashes <dir>` — Atomically persist completed crash reports to `<dir>/crash_<id>.txt`
- `--klog-probe` — Run `/dev/klog` double-open diagnostic probe

## Build from Source

```powershell
.\build.ps1
```

## License

`GPL-3.0-only` — see [LICENSE.txt](LICENSE.txt).
