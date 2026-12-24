"""Official MCP Python SDK E2E test for unified ps5-log-mcp v0.2.0 (10 tools: logs + crashes)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.asyncio
async def test_ps5_log_mcp_unified_e2e() -> None:
    pin = "910099"
    proc = subprocess.Popen(
        ["cargo", "run", "--quiet", "-p", "ps5-log-core", "--example", "mock_log_mcp", "--", pin],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        ready = proc.stdout.readline().strip()
        assert ready.startswith("READY "), f"unexpected startup: {ready}"
        port = int(ready.split()[1])
        url = f"http://127.0.0.1:{port}/mcp"

        async with httpx.AsyncClient() as raw:
            r = await raw.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            assert r.status_code == 401

        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {pin}"}) as hc:
            async with streamable_http_client(url, http_client=hc) as (r, w):
                async with ClientSession(r, w) as s:
                    init = await s.initialize()
                    assert init.server_info.name == "ps5-logd"

                    tools = await s.list_tools()
                    names = {t.name for t in tools.tools}
                    assert names == {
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
                    }

                    # 1. Log status & incremental tail
                    st = json.loads((await s.call_tool("ps5_log_status", {})).content[0].text)
                    assert st["crash_reports_captured"] == 1
                    cursor = st["latest_seq"]

                    mk = json.loads(
                        (await s.call_tool("ps5_log_mark", {"label": "frame_capture"})).content[0].text
                    )
                    assert mk["seq"] == cursor + 1

                    inc = json.loads(
                        (await s.call_tool("ps5_log_tail", {"since_seq": cursor})).content[0].text
                    )
                    assert inc["returned"] == 1
                    assert inc["entries"][0]["level"] == "mark"

                    # 2. Unified crash tools on :9100 (same names & schemas as legacy :9098!)
                    cst = json.loads((await s.call_tool("ps5_crash_status", {})).content[0].text)
                    assert cst["klog_owner"] == "ps5-logd"
                    assert cst["in_memory_reports"] == 1

                    clist = json.loads(
                        (await s.call_tool("ps5_crash_list_reports", {})).content[0].text
                    )
                    assert clist["returned"] == 1
                    rep_id = clist["reports"][0]["report_id"]
                    assert rep_id == "klog/crash_1"

                    # Security: traversal & pin.txt blocked
                    bad = await s.call_tool("ps5_crash_read_report", {"report_id": "local/pin.txt"})
                    assert bad.is_error is True

                    # Read captured klog crash report (contains [MARK] pre-context + SIGSEGV + regs)
                    rep = json.loads(
                        (await s.call_tool("ps5_crash_read_report", {"report_id": rep_id})).content[0].text
                    )
                    assert "[MARK] before_test_crash" in rep["text"]
                    assert "SIGSEGV" in rep["text"]
                    assert rep["truncated"] is False

                    # Extract addresses with auto-detected load_base
                    ext = json.loads(
                        (await s.call_tool("ps5_crash_extract_addresses", {"report_id": rep_id})).content[0].text
                    )
                    assert ext["signal"] == "SIGSEGV"
                    assert ext["rip"] == "0x00000008000412a0"
                    offsets = [a["offset"] for a in ext["addresses"]]
                    assert "0x412a0" in offsets
                    assert "0x12340" in offsets

                    # ps5_crash_klog_tail reads from LogRing (zero extra /dev/klog opens)
                    kt = json.loads(
                        (await s.call_tool("ps5_crash_klog_tail", {"filter": "RADV"})).content[0].text
                    )
                    assert kt["source"] == "log_ring"
                    assert "pipeline cache miss" in kt["text"]

                    # Clear log ring does NOT erase captured crash reports!
                    await s.call_tool("ps5_log_clear", {})
                    clist2 = json.loads(
                        (await s.call_tool("ps5_crash_list_reports", {})).content[0].text
                    )
                    assert clist2["returned"] == 1
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
