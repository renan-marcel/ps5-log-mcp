"""Official MCP Python SDK E2E test for ps5-log-mcp (Streamable HTTP)."""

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
async def test_ps5_log_mcp_e2e() -> None:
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
                    }

                    st = json.loads((await s.call_tool("ps5_log_status", {})).content[0].text)
                    assert st["buffered"] == 3
                    assert st["error_count"] == 1
                    assert st["warn_count"] == 1

                    # Tail errors only
                    errs = json.loads(
                        (await s.call_tool("ps5_log_tail", {"level": "error"})).content[0].text
                    )
                    assert errs["returned"] == 1
                    cursor = errs["latest_seq"]

                    # Inject timeline marker and read incrementally with since_seq
                    mk = json.loads(
                        (await s.call_tool("ps5_log_mark", {"label": "frame_capture"})).content[0].text
                    )
                    assert mk["seq"] == cursor + 1

                    inc = json.loads(
                        (await s.call_tool("ps5_log_tail", {"since_seq": cursor})).content[0].text
                    )
                    assert inc["returned"] == 1
                    assert inc["entries"][0]["level"] == "mark"
                    assert "frame_capture" in inc["entries"][0]["line"]

                    # Search
                    srch = json.loads(
                        (await s.call_tool("ps5_log_search", {"query": "radv"})).content[0].text
                    )
                    assert srch["returned"] == 1

                    # Clear buffer
                    clr = json.loads((await s.call_tool("ps5_log_clear", {})).content[0].text)
                    assert clr["ok"] is True
                    st2 = json.loads((await s.call_tool("ps5_log_status", {})).content[0].text)
                    assert st2["buffered"] == 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
