"""Unit tests for Verity471 Intel471 client — mocked HTTP only."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import httpx
import pytest

import intel471_client as i471


@pytest.fixture(autouse=True)
def _creds(monkeypatch):
    monkeypatch.setenv("INTEL471_CLIENT_ID", "test-client-id")
    monkeypatch.setenv("INTEL471_CLIENT_SECRET", "test-client-secret")
    # Avoid Key Vault side effects from a prior import
    monkeypatch.setattr(i471, "_env", lambda n: {
        "INTEL471_CLIENT_ID": "test-client-id",
        "INTEL471_CLIENT_SECRET": "test-client-secret",
    }.get(n))


def _mock_response(payload: dict, status: int = 200) -> MagicMock:
    r = MagicMock(spec=httpx.Response)
    r.status_code = status
    r.text = json.dumps(payload)
    r.json.return_value = payload
    if status >= 400:
        r.raise_for_status.side_effect = httpx.HTTPStatusError(
            "err", request=MagicMock(), response=r,
        )
    else:
        r.raise_for_status.return_value = None
    return r


class TestNormalize:
    def test_normalize_report(self):
        raw = {
            "id": "report--abc",
            "type": "spot",
            "title": "Actor XYZ activity",
            "body": "<p>Hello <b>world</b></p>",
            "released_ts": "2026-04-01T00:00:00Z",
            "creation_ts": "2026-04-01T00:00:00Z",
            "entities": [{"type": "Handle", "value": "xyz"}],
            "links": {
                "verity_portal": {
                    "href": "https://verity.intel471.com/intelligence/spot/report--abc"
                }
            },
            "classification": {"girs": [{"path": "1.1.1", "name": "Ransomware"}]},
        }
        out = i471.normalize_report(raw, threat_type="spot")
        assert out["uid"] == "report--abc"
        assert out["summary"] == "Hello world"
        assert out["full_text"] == "Hello world"
        assert out["threat_actor"] == "xyz"
        assert out["date"] == "2026-04-01T00:00:00Z"
        assert out["portal_url"].endswith("report--abc")
        assert out["threat_type"] == "spot"
        assert out["source"] == "Intel471"
        assert out["classification"] == ["1.1.1"]

    def test_normalize_breach_alert(self):
        raw = {
            "id": "report--breach1",
            "type": "breach_alert",
            "title": "Acme Corp possibly compromised",
            "body": "<p>Breach details</p>",
            "actor_or_group": "LockBit",
            "confidence": {"level": "high"},
            "victims": [{
                "name": "Acme Corp",
                "industries": [{"industry": "Manufacturing"}],
            }],
            "released_ts": "2026-04-02T00:00:00Z",
            "creation_ts": "2026-04-02T00:00:00Z",
            "links": {
                "verity_portal": {"href": "https://verity.intel471.com/ba/1"}
            },
        }
        out = i471.normalize_breach_alert(raw)
        assert out["victim"] == "Acme Corp"
        assert out["victims"] == ["Acme Corp"]
        assert out["actor"] == "LockBit"
        assert out["threat_actor"] == "LockBit"
        assert out["confidence"] == "high"
        assert out["industry"] == "Manufacturing"
        assert out["threat_type"] == "breach_alert"
        assert "Breach details" in out["full_text"]

    def test_normalize_indicator(self):
        raw = {
            "id": "malware-indicator--1",
            "type": "url",
            "description": "c2 url",
            "confidence": 75,
            "activity": {
                "first_seen_ts": "2020-01-01T00:00:00Z",
                "last_seen_ts": "2026-01-01T00:00:00Z",
            },
            "data": {"url": "http://evil.example/gate"},
            "threat": {
                "type": "malware",
                "data": {
                    "malware": {"family": "pony"},
                    "malware_family": {"name": "pony"},
                },
            },
        }
        out = i471.normalize_indicator(raw)
        assert out["value"] == "http://evil.example/gate"
        assert out["type"] == "url"
        assert out["confidence"] == 75
        assert out["threat_type"] == "malware"
        assert out["malware_family"] == "pony"
        assert out["valid_from"] == "2020-01-01T00:00:00Z"
        assert out["valid_until"] == "2026-01-01T00:00:00Z"

    def test_normalize_indicator_ipv4(self):
        raw = {
            "type": "ipv4",
            "confidence": 40,
            "data": {"ipv4": {"ip_address": "1.2.3.4"}},
            "threat": {"type": "malware", "data": {}},
            "activity": {},
        }
        out = i471.normalize_indicator(raw)
        assert out["value"] == "1.2.3.4"


class TestStreamPaging:
    def test_from_once_then_cursor_no_until(self):
        pages = [
            {
                "count": 3,
                "cursor_next": "CUR1",
                "reports": [{"id": "r1", "title": "A", "type": "spot", "body": "a"}],
            },
            {
                "count": 3,
                "cursor_next": "CUR2",
                "reports": [{"id": "r2", "title": "B", "type": "spot", "body": "b"}],
            },
            {
                "count": 3,
                "reports": [{"id": "r3", "title": "C", "type": "spot", "body": "c"}],
            },
        ]
        calls = []

        def fake_get(path, params=None):
            calls.append(dict(params or {}))
            return pages[len(calls) - 1]

        with patch.object(i471, "i471_get", side_effect=fake_get):
            result = i471.stream_pages(
                i471.STREAM_SPOT,
                from_ms=1_700_000_000_000,
                size=1,
                max_pages=5,
                max_items=10,
                items_key="reports",
            )

        assert len(result["reports"]) == 3
        assert "until" not in calls[0]
        assert calls[0]["from"] == 1_700_000_000_000
        assert "cursor" not in calls[0]
        assert calls[1].get("cursor") == "CUR1"
        assert "from" not in calls[1]
        assert "until" not in calls[1]
        assert calls[2].get("cursor") == "CUR2"

    def test_stop_when_page_shorter_than_size(self):
        def fake_get(path, params=None):
            return {
                "count": 1,
                "cursor_next": "MORE",
                "indicators": [{"id": "i1", "type": "url", "data": {"url": "http://x"}}],
            }

        with patch.object(i471, "i471_get", side_effect=fake_get):
            result = i471.stream_pages(
                i471.STREAM_INDICATORS,
                from_ms=1,
                size=10,
                max_pages=5,
                max_items=100,
                items_key="indicators",
            )
        assert result["pages"] == 1
        assert len(result["indicators"]) == 1


class TestFetchWrappers:
    def test_fetch_indicators_uses_threat_type_malware(self):
        captured = {}

        def fake_stream(path, **kwargs):
            captured["path"] = path
            captured["extra"] = kwargs.get("extra_params")
            return {
                "count": 1,
                "cursor_next": None,
                "indicators": [{
                    "id": "ind-1",
                    "type": "domain",
                    "confidence": 50,
                    "description": "bad",
                    "data": {"domain": "evil.test"},
                    "threat": {
                        "type": "malware",
                        "data": {"malware_family": {"name": "emotet"}},
                    },
                    "activity": {"first_seen_ts": "2024-01-01T00:00:00Z"},
                }],
            }

        with patch.object(i471, "stream_pages", side_effect=fake_stream):
            out = i471.fetch_indicators(text_filter="evil.test", limit=5, lookback_days=0)

        assert captured["path"] == i471.STREAM_INDICATORS
        assert captured["extra"]["threat_type"] == "malware"
        assert captured["extra"]["text_filter"] == "evil.test"
        assert captured["extra"]["type"] == "domain"  # auto-detected from value
        assert out["indicators"][0]["value"] == "evil.test"
        assert out["indicators"][0]["malware_family"] == "emotet"
        assert out["source"] == "Intel471"

    def test_fetch_breach_alerts_dedupes_titles(self):
        def fake_stream(path, **kwargs):
            return {
                "count": 2,
                "reports": [
                    {
                        "id": "a",
                        "title": "Same title",
                        "actor_or_group": "X",
                        "victims": [{"name": "OrgA"}],
                        "confidence": {"level": "low"},
                        "body": "one",
                    },
                    {
                        "id": "b",
                        "title": "Same title",
                        "actor_or_group": "Y",
                        "victims": [{"name": "OrgB"}],
                        "confidence": {"level": "high"},
                        "body": "two",
                    },
                ],
            }

        with patch.object(i471, "stream_pages", side_effect=fake_stream):
            out = i471.fetch_breach_alerts(limit=10)
        assert len(out["alerts"]) == 1
        assert out["alerts"][0]["victim"] == "OrgA"

    def test_no_titan_host_in_get(self):
        seen = {}

        class FakeClient:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, params=None, auth=None):
                seen["url"] = url
                seen["auth"] = auth
                return _mock_response({"count": 0, "indicators": []})

        with patch.object(i471.httpx, "Client", FakeClient):
            i471.i471_get(i471.STREAM_INDICATORS, {"size": 1, "threat_type": "malware"})

        assert seen["url"].startswith("https://api.intel471.cloud/")
        assert "api.intel471.com" not in seen["url"]
        assert seen["auth"] == ("test-client-id", "test-client-secret")

    def test_missing_creds(self, monkeypatch):
        monkeypatch.delenv("INTEL471_CLIENT_ID", raising=False)
        monkeypatch.delenv("INTEL471_CLIENT_SECRET", raising=False)
        import _shared
        monkeypatch.setattr(_shared, "_SECRETS", {})
        err = i471.creds_needed()
        assert err and "missing credentials" in err["error"]
        out = i471.fetch_indicators(text_filter="x")
        assert "error" in out
