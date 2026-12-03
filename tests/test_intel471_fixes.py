"""Tests for Intel 471 report_detail routing, indicator search, and alert sort."""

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


class TestUidRouting:
    def test_classify_report_uid(self):
        assert i471.classify_uid("report--abc-123") == "report_uid"

    def test_classify_24_hex(self):
        assert i471.classify_uid("6abe7d9e001ae86dac7e3c72") == "watcher_alert_id"

    def test_classify_numeric(self):
        assert i471.classify_uid("5396325571") == "watcher_alert_id"

    def test_report_detail_routes_hex_to_watcher_then_tq(self):
        aid = "6abe7d9e001ae86dac7e3c72"
        calls = []

        def fake_get(path, params=None):
            calls.append(path)
            return {"error": "HTTP 404", "detail": "Not found"}

        tq_payload = {
            "uid": aid,
            "type": "watcher_alert",
            "title": f"Intel 471 Alert {aid}",
            "resolved_via": "threatq_event_attributes",
            "source": "ThreatQ",
            "attributes": {"UID": aid, "Status": "unread"},
        }

        with patch.object(i471, "i471_get", side_effect=fake_get):
            with patch.object(i471, "_tq_watcher_alert_fallback", return_value=tq_payload):
                out = i471.fetch_report_detail(aid)

        assert any(path.endswith(f"/alerts/{aid}") for path in calls)
        assert not any("/reports/" in p for p in calls)
        assert out["resolved_via"] == "threatq_event_attributes"
        assert out["uid"] == aid
        assert "error" not in out

    def test_report_detail_hex_unresolved_when_tq_misses(self):
        aid = "6abe7d9e001ae86dac7e3c72"

        with patch.object(i471, "i471_get", return_value={"error": "HTTP 400", "detail": "nf"}):
            with patch.object(
                i471, "_tq_watcher_alert_fallback",
                return_value={"error": "not_found_in_threatq", "id": aid},
            ):
                out = i471.fetch_report_detail(aid)

        assert out["error"] == "unresolved_id"
        assert out["threatq_error"] == "not_found_in_threatq"
        assert "HTTP 404" not in out["error"]

    def test_report_detail_hex_success(self):
        aid = "6abe7d9e001ae86dac7e3c72"

        def fake_get(path, params=None):
            assert path == f"{i471.WATCHER_ALERT_BY_ID}/{aid}"
            return {
                "id": aid,
                "creation_ts": "2026-01-01T00:00:00Z",
                "status": "generated",
                "source_type": "forum_post",
                "source_id": "post--1",
                "highlights": [{"field_name": "title", "snippets": ["hello"]}],
                "links": {"verity_portal": {"href": "https://example/alerts/1"}},
            }

        with patch.object(i471, "i471_get", side_effect=fake_get):
            out = i471.fetch_report_detail(aid)
        assert out["type"] == "watcher_alert"
        assert out["uid"] == aid
        assert "hello" in (out.get("summary") or "")

    def test_report_uid_still_hits_report_paths(self):
        calls = []

        def fake_get(path, params=None):
            calls.append(path)
            if path.endswith("/spot/report--abc"):
                return {
                    "id": "report--abc",
                    "title": "T",
                    "body": "body",
                    "type": "spot",
                }
            return {"error": "HTTP 404", "detail": "nf"}

        with patch.object(i471, "i471_get", side_effect=fake_get):
            out = i471.fetch_report_detail("report--abc")
        assert out["uid"] == "report--abc"
        assert any("/reports/spot/report--abc" in p for p in calls)

    def test_unknown_id_structured_error(self):
        out = i471.fetch_report_detail("not-a-valid-id")
        assert out["error"] == "unresolved_id"
        assert out["id_format"] == "unknown"


class TestIndicatorSearch:
    def test_type_aliases(self):
        assert i471.resolve_indicator_type("sha256", "") == "file"
        assert i471.resolve_indicator_type("md5", "") == "file"
        assert i471.resolve_indicator_type("ip", "") == "ipv4"
        assert i471.resolve_indicator_type("", "a" * 64) == "file"
        assert i471.resolve_indicator_type("", "1.2.3.4") == "ipv4"

    def test_lookback_zero_omits_from(self):
        captured = {}

        def fake_stream(path, **kwargs):
            captured.update(kwargs)
            return {"count": 0, "indicators": []}

        with patch.object(i471, "stream_pages", side_effect=fake_stream):
            i471.fetch_indicators(text_filter="abc", lookback_days=0, limit=5)
        assert captured["from_ms"] is None
        assert captured["extra_params"]["threat_type"] == "malware"
        assert captured["extra_params"]["text_filter"] == "abc"

    def test_sha256_maps_to_file_type(self):
        captured = {}
        digest = "a" * 64

        def fake_stream(path, **kwargs):
            captured["extra"] = kwargs.get("extra_params")
            return {"count": 0, "indicators": []}

        with patch.object(i471, "stream_pages", side_effect=fake_stream):
            i471.fetch_indicators(
                text_filter=digest, indicator_type="sha256", lookback_days=0, limit=5,
            )
        assert captured["extra"]["type"] == "file"

    def test_debug_logs_url_and_params(self, caplog):
        import logging

        class FakeClient:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def get(self, url, params=None, auth=None):
                return _mock_response({"count": 0, "indicators": []})

        with patch.object(i471.httpx, "Client", FakeClient):
            with caplog.at_level(logging.DEBUG, logger="cti-feeds"):
                i471.i471_get(i471.STREAM_INDICATORS, {
                    "text_filter": "evil.test",
                    "threat_type": "malware",
                    "type": "domain",
                })
        joined = " ".join(r.message for r in caplog.records)
        assert "intel471 GET" in joined
        assert "text_filter" in joined
        assert "test-client-secret" not in joined

    def test_roundtrip_search_after_stream_fixture(self):
        """Prove: unfiltered stream sample → search by value returns it.

        Known-positive shape (matches live Verity malware stream):
        URL indicator value ``tcp://140.82.121.3:28050`` with type=url,
        threat_type=malware, text_filter=<value>, no ``from`` bound.
        """
        known_value = "tcp://140.82.121.3:28050"
        sample = {
            "id": "malware-indicator--1",
            "type": "url",
            "confidence": 80,
            "description": "c2",
            "data": {"url": known_value},
            "threat": {"type": "malware", "data": {"malware_family": {"name": "asyncrat"}}},
            "activity": {
                "first_seen_ts": "2020-01-01T00:00:00Z",
                "last_seen_ts": "2026-10-01T00:00:00Z",
            },
        }
        calls = []

        def fake_get(path, params=None):
            calls.append(dict(params or {}))
            if params and params.get("text_filter"):
                assert params.get("type") == "url"
                assert params.get("threat_type") == "malware"
                assert "from" not in params  # lookback 0
                assert params["text_filter"] == known_value
                return {"count": 1, "indicators": [sample]}
            return {"count": 1, "indicators": [sample]}

        with patch.object(i471, "i471_get", side_effect=fake_get):
            stream = i471.fetch_indicators(limit=3, lookback_days=30)
            val = stream["indicators"][0]["value"]
            assert val == known_value
            hit = i471.fetch_indicators(
                text_filter=val, indicator_type="url", lookback_days=0, limit=5,
            )
        assert hit["indicators"][0]["value"] == known_value
        assert hit["total"] == 1


def _alert_reports(n: int = 150, newest_ts: str = "2026-10-09T16:00:00Z") -> list:
    """Ascending stream fixture; newest alert is last."""
    reports = []
    for i in range(n):
        day = 1 + (i // 50)
        reports.append({
            "id": f"r{i}",
            "title": f"Alert {i}",
            "released_ts": f"2026-10-0{min(day, 6)}T12:00:00Z",
            "creation_ts": f"2026-10-0{min(day, 6)}T12:00:00Z",
            "body": "x",
            "victims": [],
        })
    reports.append({
        "id": "newest",
        "title": "Brand New",
        "released_ts": newest_ts,
        "creation_ts": newest_ts,
        "body": "y",
        "victims": [],
    })
    return reports


class TestAlertSort:
    def test_newest_first_is_max_created_across_window(self):
        reports = _alert_reports()
        window_max = max(
            (r.get("creation_ts") or r.get("released_ts") or "") for r in reports
        )

        def fake_stream(path, **kwargs):
            assert kwargs["max_items"] == i471.I471_ALERTS_WINDOW_CAP
            assert kwargs["max_pages"] == i471.I471_ALERTS_MAX_PAGES
            return {"count": len(reports), "cursor_next": "STREAM", "reports": reports}

        with patch.object(i471, "stream_pages", side_effect=fake_stream):
            out = i471.fetch_breach_alerts(limit=5, sort="newest")

        assert out["sort"] == "newest"
        first_created = out["alerts"][0].get("created") or out["alerts"][0].get("date")
        assert first_created == window_max
        assert out["alerts"][0]["title"] == "Brand New"
        assert out["window_collected"] == len(reports)
        # Newest-first cursor (not the Verity stream cursor)
        assert out["cursor_next"]
        assert out["cursor_next"].startswith(i471._NEWEST_CURSOR_PREFIX)

    def test_newest_cursor_pages_in_newest_first_order(self):
        reports = _alert_reports(n=30)

        def fake_stream(path, **kwargs):
            return {"count": len(reports), "reports": reports}

        with patch.object(i471, "stream_pages", side_effect=fake_stream):
            page1 = i471.fetch_breach_alerts(limit=10, sort="newest")
            page2 = i471.fetch_breach_alerts(
                limit=10, sort="newest", cursor=page1["cursor_next"],
            )

        assert page1["offset"] == 0
        assert page2["offset"] == 10
        # No overlap; page2 continues descending
        ids1 = {a["uid"] for a in page1["alerts"]}
        ids2 = {a["uid"] for a in page2["alerts"]}
        assert not ids1 & ids2
        d1 = page1["alerts"][-1].get("date") or ""
        d2 = page2["alerts"][0].get("date") or ""
        assert d2 <= d1

    def test_oldest_sort(self):
        def fake_stream(path, **kwargs):
            return {
                "count": 2,
                "reports": [
                    {
                        "id": "a",
                        "title": "Old",
                        "released_ts": "2026-01-01T00:00:00Z",
                        "creation_ts": "2026-01-01T00:00:00Z",
                        "body": "x",
                        "victims": [],
                    },
                    {
                        "id": "b",
                        "title": "New",
                        "released_ts": "2026-10-01T00:00:00Z",
                        "creation_ts": "2026-10-01T00:00:00Z",
                        "body": "y",
                        "victims": [],
                    },
                ],
            }

        with patch.object(i471, "stream_pages", side_effect=fake_stream):
            out = i471.fetch_breach_alerts(limit=10, sort="oldest")
        assert out["sort"] == "oldest"
        assert out["alerts"][0]["title"] == "Old"
