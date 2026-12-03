"""Ensure every MCP tool response carries a server_version stamp."""

from __future__ import annotations

from _shared import SERVER_VERSION, stamp, versioned


def test_server_version_format():
    assert "+" in SERVER_VERSION
    ts, sha = SERVER_VERSION.split("+", 1)
    assert ts.endswith("Z")
    assert len(sha) >= 4


def test_stamp_adds_field():
    out = stamp({"ok": True})
    assert out["ok"] is True
    assert out["server_version"] == SERVER_VERSION


def test_versioned_decorator():
    @versioned
    def tool():
        return {"alerts": []}

    out = tool()
    assert out["server_version"] == SERVER_VERSION
    assert out["alerts"] == []


def test_intel471_tool_stamped(monkeypatch):
    import intel471_server as srv

    monkeypatch.setattr(srv, "creds_needed", lambda: None)
    monkeypatch.setattr(
        srv, "fetch_breach_alerts",
        lambda **k: {"alerts": [], "sort": "newest", "total": 0},
    )
    out = srv.intel471_alerts(limit=1)
    assert out["server_version"] == SERVER_VERSION


def test_rapid7_cve_stamped(monkeypatch):
    import rapid7_server as srv

    monkeypatch.setattr(srv, "_need", lambda *a: None)
    monkeypatch.setattr(srv, "_env", lambda n: "x")
    out = srv.rapid7_vuln_search(cve_id="CVE-2024-1")
    assert out["filter_mode"] == "cve_unsupported"
    assert out["server_version"] == SERVER_VERSION
