# ps5-log-mcp

**Native `#![no_std]` Rust PS5 Real-Time Log Stream MCP Server (`ps5-logd.elf`)** for the [PS5 MCP Suite](https://renan-marcel.github.io/ps5-mcp-suite/).

Captures `/dev/klog` in strictly non-blocking mode into a zero-SSD, zero-heap **256-line circular ring buffer** in BSS memory, exposing **MCP Streamable HTTP (`2025-03-26`)** on port `9100` (powered by [`ps5-mcp-core`](https://github.com/renan-marcel/ps5-mcp-core) + [`PS5_PayloadSDK`](https://github.com/renan-marcel/PS5_PayloadSDK)) and a live **Web Log Tailer** at `http://IP_DO_PS5:9100/`.

## MCP Tools (5)

| Tool | Description |
| :--- | :--- |
| `ps5_log_status` | Firmware, version, `/dev/klog` availability, buffer depth, cursor range (`oldest_seq..latest_seq`), and warn/error counts. |
| `ps5_log_tail` | Structured incremental tail (`since_seq`, `limit`, `filter`, minimum `level`) preserving LLM context. |
| `ps5_log_search` | Case-insensitive search across all buffered entries with optional severity filter. |
| `ps5_log_mark` | Inject a `[MARK] <label>` timeline marker to correlate logs with screenshots, clips, and controller inputs. |
| `ps5_log_clear` | Clear the in-memory ring buffer while keeping monotonic sequence numbering. |

## Quick Start

```bash
# Claude Code (replace IP_DO_PS5 and SEU_PIN)
claude mcp add --transport http ps5-log http://IP_DO_PS5:9100/mcp \
  --header "Authorization: Bearer SEU_PIN"
```

## Build from Source

```powershell
.\build.ps1
```

## License

`GPL-3.0-only` — see [LICENSE.txt](LICENSE.txt).
