"""Tests for ThreatQ type-15 parsing and recent-indicator chunking/retry."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import httpx
import pytest

import threatq_server as tq


@pytest.fixture(autouse=True)
def _creds(monkeypatch):
    monkeypatch.setenv("TQ_URL", "https://tq.example")
    monkeypatch.setenv("TQ_CLIENT_ID", "cid")
    monkeypatch.setenv("TQ_CLIENT_SECRET", "csec")
    monkeypatch.setattr(tq, "_env", lambda n: {
        "TQ_URL": "https://tq.example",
        "TQ_CLIENT_ID": "cid",
        "TQ_CLIENT_SECRET": "csec",
    }.get(n))
    monkeypatch.setattr(tq, "_TQ_TOKEN", "tok")
    monkeypatch.setattr(tq, "_TQ_TYPE_CACHE", {"ip address": 1, "sha-256": 2})


class TestI471TitleParse:
    def test_hex_with_type(self):
        out = tq.parse_i471_event_title(
            "Intel 471 Alert 6abe7d9e001ae86dac7e3c72 [Type: Malware Report]"
        )
        assert out["i471_id"] == "6abe7d9e001ae86dac7e3c72"
        assert out["i471_alert_type"] == "Malware Report"
        assert out["lookup_hint"] == "report_detail"

    def test_hex_without_type(self):
        out = tq.parse_i471_event_title("Intel 471 Alert 6abe7d9e001ae86dac7e3c72")
        assert out["i471_id"] == "6abe7d9e001ae86dac7e3c72"
        assert out["i471_alert_type"] is None
        assert out["lookup_hint"] == "report_detail"

    def test_title_only(self):
        title = (
            "Chinese Government-linked Cyber Threat Actors Combine Automated "
            "and Hands-on Hacking Tools to Steal Sensitive Data"
        )
        out = tq.parse_i471_event_title(title)
        assert out["i471_id"] is None
        assert out["i471_alert_type"] is None
        assert out["lookup_hint"] == "reports_search_by_title"


class TestTqI471AlertLookup:
    def test_lookup_by_wildcard_title(self):
        aid = "6abe60c0001ae86dac6b46a7"
        payload = {
            "data": [{
                "id": 99,
                "title": f"Intel 471 Alert {aid} [Type: Instant Message]",
                "created_at": "2026-01-01T00:00:00Z",
                "happened_at": "2026-01-01T00:00:00Z",
                "attributes": [
                    {"name": "UID", "value": aid},
                    {"name": "Status", "value": "unread"},
                    {"name": "Watcher Group Name", "value": "NK IT fraud"},
                    {"name": "Message Text", "value": "hello from telegram"},
                    {"name": "Channel URL", "value": "https://t.me/x"},
                ],
                "tags": [],
            }],
        }

        class FakeClient:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, headers=None, params=None):
                assert (params or {}).get("title") == f"%{aid}%"
                r = MagicMock()
                r.raise_for_status.return_value = None
                r.json.return_value = payload
                return r

        with patch.object(tq.httpx, "Client", FakeClient):
            out = tq.lookup_i471_alert_event(aid)

        assert out["resolved_via"] == "threatq_event_attributes"
        assert out["uid"] == aid
        assert out["i471_alert_type"] == "Instant Message"
        assert out["attributes"]["Message Text"] == "hello from telegram"
        assert "hello from telegram" in (out.get("full_text") or "")


class TestTqEventsType15:
    def test_events_include_parsed_fields(self):
        payload = {
            "total": 2,
            "data": [
                {
                    "id": 1,
                    "title": "Intel 471 Alert aabbccddeeff001122334455 [Type: Spot]",
                    "type_id": 15,
                    "created_at": "2026-01-01T00:00:00Z",
                    "description": "",
                    "tags": [],
                },
                {
                    "id": 2,
                    "title": "Some Full Report Title Without An Id",
                    "type_id": 15,
                    "created_at": "2026-01-02T00:00:00Z",
                    "description": "",
                    "tags": [],
                },
            ],
        }

        class FakeClient:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, headers=None, params=None):
                r = MagicMock()
                r.raise_for_status.return_value = None
                r.json.return_value = payload
                return r

        with patch.object(tq.httpx, "Client", FakeClient):
            out = tq.tq_events(limit=10, type_id=15)

        assert out["events"][0]["i471_id"] == "aabbccddeeff001122334455"
        assert out["events"][0]["lookup_hint"] == "report_detail"
        assert out["events"][1]["i471_id"] is None
        assert out["events"][1]["lookup_hint"] == "reports_search_by_title"


class TestRecentIndicators:
    def test_filtered_chunks_and_retries(self):
        calls = []

        def fake_get(params, timeout):
            calls.append({"params": dict(params), "timeout": timeout})
            if len(calls) == 1:
                # Simulate timeout on first chunk attempt pair via error once
                # then succeed — exercise retry inside _tq_get_indicators separately
                return {
                    "total": 25,
                    "data": [
                        {"id": i, "value": f"v{i}", "type": {"name": "IP Address"},
                         "created_at": "2026-01-01", "sources": [], "tags": []}
                        for i in range(8)
                    ],
                }
            if len(calls) == 2:
                return {
                    "total": 25,
                    "data": [
                        {"id": 100 + i, "value": f"v{100+i}", "type": {"name": "IP Address"},
                         "created_at": "2026-01-01", "sources": [], "tags": []}
                        for i in range(8)
                    ],
                }
            return {
                "total": 25,
                "data": [
                    {"id": 200 + i, "value": f"v{200+i}", "type": {"name": "IP Address"},
                     "created_at": "2026-01-01", "sources": [], "tags": []}
                    for i in range(8)
                ],
            }

        with patch.object(tq, "_tq_get_indicators", side_effect=fake_get):
            out = tq.tq_recent_indicators(indicator_type="IP Address", limit=20)

        assert len(out["indicators"]) == 20
        assert len(calls) >= 3
        assert calls[0]["params"]["limit"] == tq._TQ_CHUNK
        assert calls[0]["params"]["type_id"] == 1
        # Filtered queries use the extended timeout
        assert calls[0]["timeout"] == tq._TQ_FILTERED_TIMEOUT

    def test_timeout_retries_once(self):
        attempts = {"n": 0}

        class FakeClient:
            def __init__(self, *a, **k):
                self.timeout = k.get("timeout")

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, headers=None, params=None):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise httpx.ReadTimeout("The read operation timed out")
                r = MagicMock()
                r.raise_for_status.return_value = None
                r.json.return_value = {"total": 1, "data": [{"id": 1, "value": "1.1.1.1"}]}
                return r

        with patch.object(tq.httpx, "Client", FakeClient):
            with patch.object(tq.time, "sleep", return_value=None):
                out = tq._tq_get_indicators(
                    {"limit": 5, "type_id": 1}, timeout=tq._TQ_FILTERED_TIMEOUT,
                )
        assert attempts["n"] == 2
        assert out["total"] == 1


class TestAuthRefreshOn401:
    def test_request_get_retries_after_401(self):
        calls = {"n": 0}
        tokens = []

        class FakeResp:
            def __init__(self, status_code, payload=None, text=""):
                self.status_code = status_code
                self._payload = payload or {}
                self.text = text

            def raise_for_status(self):
                if self.status_code >= 400:
                    raise httpx.HTTPStatusError(
                        "err", request=MagicMock(), response=self,
                    )

            def json(self):
                return self._payload

        class FakeClient:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, headers=None, params=None):
                calls["n"] += 1
                tokens.append((headers or {}).get("Authorization"))
                if calls["n"] == 1:
                    return FakeResp(401, text="")
                return FakeResp(200, {"total": 1, "data": [{"id": 1, "value": "x"}]})

            def post(self, url, auth=None, data=None):
                r = MagicMock()
                r.raise_for_status.return_value = None
                r.json.return_value = {"access_token": "fresh-tok"}
                return r

        # Fixture seeds a cached bearer; 401 must force a new /api/token fetch.
        assert tq._TQ_TOKEN == "tok"
        with patch.object(tq.httpx, "Client", FakeClient):
            with patch.object(tq, "_reload_secrets") as reload_mock:
                out = tq._tq_request_get("/api/indicators", params={"limit": 1})

        assert calls["n"] == 2
        assert tokens[0] == "Bearer tok"
        assert tokens[1] == "Bearer fresh-tok"
        assert out["total"] == 1
        assert tq._TQ_TOKEN == "fresh-tok"
        reload_mock.assert_called_once()
