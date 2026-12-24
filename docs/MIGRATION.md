# Migration Guide: `:9098` (`ps5-crashd`) → `:9100` (`ps5-logd` v0.2.0)

## Why This Change Happened

Phase 0 testing on real PS5 hardware (FW `13.60`, see [`docs/klog-findings.md`](klog-findings.md)) confirmed that `/dev/klog` enforces FreeBSD's exclusive single-reader lock (`open()` returns `errno = 16 / EBUSY` for any second reader). Running both `ps5-logd.elf` and `ps5-crashd.elf` simultaneously caused `ps5-crashd` to lose 100% of `/dev/klog` crash events.

Starting with **`ps5-log-mcp v0.2.0`**, `ps5-logd.elf` (`:9100`) is the **single `/dev/klog` owner** on the PS5 and exposes **all 10 tools** (`5 ps5_log_*` + `5 ps5_crash_*`) with identical tool names and schemas.

## How to Migrate MCP Clients

Simply remove the legacy `:9098` server entry and point your agent to `:9100` using your `ps5-logd` PIN (from `/data/ps5-log-mcp/pin.txt`):

### Claude Code
```bash
claude mcp remove ps5-crash
claude mcp add --transport http ps5-log http://IP_DO_PS5:9100/mcp \
  --header "Authorization: Bearer SEU_PIN_DO_LOGD"
```

### Codex CLI
```powershell
$env:PS5_LOG_PIN = "SEU_PIN_DO_LOGD"
codex mcp remove ps5-crash
codex mcp add ps5-log --url http://IP_DO_PS5:9100/mcp --bearer-token-env-var PS5_LOG_PIN
```

### Antigravity (`~/.gemini/config/mcp_config.json`)
Remove `"ps5-crash"` (`:9098`) and keep only `"ps5-log"` (`:9100`):
```json
{
  "mcpServers": {
    "ps5-log": {
      "url": "http://IP_DO_PS5:9100/mcp",
      "headers": {
        "Authorization": "Bearer SEU_PIN_DO_LOGD"
      }
    }
  }
}
```

## What Changed for `ps5_crash_*` Tools

- **Tool names & schemas:** 100% preserved (`ps5_crash_status`, `ps5_crash_list_reports`, `ps5_crash_read_report`, `ps5_crash_klog_tail`, `ps5_crash_extract_addresses`).
- **Real-time in-memory crash capture:** `ps5_crash_list_reports` now returns automatically captured klog crashes (`klog/crash_<id>`) with 32 lines of pre-context + 32 lines of post-context (including `[MARK]` markers) alongside on-disk dumps (`crash/`, `temp/`, `local/`, `launcher/`).
- **Zero SSD writes by default:** Crash reports stay in static BSS memory (16-slot FIFO). Pass `--persist-crashes <dir>` if you explicitly want atomic disk persistence.
- **Host symbolizer:** Continue using `ps5-crash-symbolizer` from `ps5-crash-mcp v0.2.0` on your PC — `ps5_crash_read_report` output is 100% compatible with `ps5_crash_parse_text` and `ps5_crash_symbolize`.
- **Legacy `ps5-crashd.elf`:** Deprecated in `ps5-crash-mcp v0.2.0`; if accidentally started while `ps5-logd.elf` is active on `:9100`, it displays a TV toast pointing to `:9100` and exits cleanly without touching `/dev/klog`.
