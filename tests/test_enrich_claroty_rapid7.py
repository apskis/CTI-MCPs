"""Tests for enrich skipped-errors, Claroty shaping/filters, Rapid7 CVE filter."""

from __future__ import annotations

from unittest.mock import patch

import enrich_server as enrich
import claroty_server as claroty
import rapid7_server as rapid7


class TestEnrichSkipped:
    def test_source_errors_move_to_skipped(self, monkeypatch):
        monkeypatch.setattr(enrich, "_env", lambda n: {
            "SHODAN_API_KEY": "k",
            "INTEL471_CLIENT_ID": "id",
            "INTEL471_CLIENT_SECRET": "sec",
            "TQ_CLIENT_ID": "tq",
            "CLAROTY_API_TOKEN": "tok",
        }.get(n))

        with patch.object(enrich, "_shodan_enrich", return_value={"error": "HTTP 401", "detail": "bad"}):
            with patch.object(enrich, "_intel471_enrich", return_value={"indicators": [], "total": 0}):
                with patch.object(enrich, "_tq_enrich", return_value={"error": "TQ query failed: Timeout"}):
                    with patch.object(enrich, "_claroty_asset_check", return_value={"matched": False}):
                        out = enrich.enrich_indicator("1.2.3.4")

        assert "shodan" not in out["sources"]
        assert "threatq" not in out["sources"]
        assert "intel471" in out["sources"]
        assert "claroty" in out["sources"]
        assert "HTTP 401" in out["skipped"]["shodan"]
        assert "TQ query failed" in out["skipped"]["threatq"]

    def test_intel471_enrich_uses_no_lookback(self):
        captured = {}

        def fake_fetch(**kwargs):
            captured.update(kwargs)
            return {"indicators": [], "total": 0}

        with patch("intel471_client.fetch_indicators", side_effect=fake_fetch):
            enrich._intel471_enrich("evil.example")

        assert captured.get("lookback_days") == 0
        assert captured.get("text_filter") == "evil.example"


class TestClarotyAuthErrors:
    def test_map_403(self):
        out = claroty._claroty_map_error({"error": "HTTP 403", "detail": "forbidden"})
        assert "rotate the xDome token" in out["error"]
        assert "claroty-api-token" in out["error"]
        assert out["http_status"] == 403

    def test_map_401(self):
        out = claroty._claroty_map_error({"error": "HTTP 401", "detail": "nope"})
        assert out["http_status"] == 401
        assert "CLAROTY_API_TOKEN" in out["error"]

    def test_other_errors_passthrough(self):
        raw = {"error": "HTTP 500", "detail": "boom"}
        assert claroty._claroty_map_error(raw) == raw

    def test_post_reloads_secrets_on_403(self, monkeypatch):
        calls = {"n": 0, "reloads": 0}

        def fake_safe(fn, url, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                return {"error": "HTTP 403", "detail": "forbidden"}
            return {"devices": [{"asset_id": "A"}], "count": 1}

        monkeypatch.setattr(claroty, "_safe", fake_safe)
        monkeypatch.setattr(claroty, "_claroty_headers", lambda: {})
        monkeypatch.setattr(claroty, "_claroty_base", lambda: "https://api.claroty.com")
        monkeypatch.setattr(
            claroty, "_reload_secrets",
            lambda: calls.__setitem__("reloads", calls["reloads"] + 1),
        )
        out = claroty._claroty_post("/api/v1/devices/", {"limit": 1})
        assert calls["n"] == 2
        assert calls["reloads"] == 1
        assert "devices" in out


class TestClarotyVulnShape:
    def test_shape_keeps_xdome_id_not_cve(self):
        shaped = claroty._shape_vuln({
            "id": "CMOVENPM",
            "name": "CVE-2026-11099",
            "cve_ids": ["CVE-2026-11099"],
            "cvss_v3_score": None,
            "adjusted_vulnerability_score": None,
            "adjusted_vulnerability_score_level": None,
            "source_name": None,
            "sources": [],
            "vulnerability_type": "Platform",
            "affected_devices_count": 279,
        })
        assert shaped["id"] == "CMOVENPM"
        assert shaped["name"] == "CVE-2026-11099"
        assert shaped["cves"] == ["CVE-2026-11099"]
        assert shaped["unscored"] is True
        assert shaped["affected_device_count_includes_retired"] is False
        assert "severity" not in shaped
        assert shaped.get("adjusted_severity") is None
        # Derived from CVE name when API source is empty.
        assert shaped["source"] == "CVE"
        assert "source_url" not in shaped

    def test_source_derived_from_elsa_advisory(self):
        shaped = claroty._shape_vuln({
            "id": "X",
            "name": "ELSA-2024-1234",
            "source_name": None,
            "sources": [],
            "vulnerability_type": "Platform",
            "cvss_v3_score": 7.0,
            "adjusted_vulnerability_score": 6.0,
            "adjusted_vulnerability_score_level": "High",
        })
        assert shaped["source"] == "Oracle ELSA"
        assert shaped["cvss_v3"] == 7.0
        assert shaped["adjusted_severity"] == "High"
        assert shaped["adjusted_score"] == 6.0

    def test_source_falls_back_to_sources_list(self):
        shaped = claroty._shape_vuln({
            "id": "X",
            "name": "n",
            "source_name": None,
            "sources": [{"name": "NVD", "url": "https://nvd.nist.gov"}],
            "cvss_v3_score": 7.0,
            "adjusted_vulnerability_score": 6.0,
            "adjusted_vulnerability_score_level": "High",
        })
        assert shaped["source"] == "NVD"
        assert "unscored" not in shaped

    def test_normalize_addrs_drops_nulls_and_parses_last_known(self):
        ips, last, stale = claroty._normalize_addrs(
            ["10.0.0.10", None, "10.0.0.11 (Last known IP)"],
        )
        assert ips == ["10.0.0.10"]
        assert last == ["10.0.0.11"]
        assert stale is True

    def test_shape_device_lists(self):
        shaped = claroty._shape_device({
            "asset_id": "A",
            "device_name": "host",
            "ip_list": ["10.0.0.1", None],
            "mac_list": ["aa:bb:cc:dd:ee:ff", None],
            "retired": False,
        })
        assert shaped["ip"] == ["10.0.0.1"]
        assert shaped["mac"] == ["aa:bb:cc:dd:ee:ff"]
        assert "last_known_ip" not in shaped

    def test_resolve_passthrough_xdome_id(self):
        assert claroty._resolve_vuln_id("CMOVENPM") == {"id": "CMOVENPM"}

    def test_resolve_cve_normalizes_case(self, monkeypatch):
        monkeypatch.setattr(claroty, "_need", lambda *a: None)

        captured = {}

        def fake_post(path, body):
            captured["body"] = body
            return {
                "vulnerabilities": [
                    {"id": "CMOVENPM", "name": "CVE-2026-11099",
                     "cve_ids": ["CVE-2026-11099"], "affected_devices_count": 279},
                ],
            }

        monkeypatch.setattr(claroty, "_claroty_post", fake_post)
        out = claroty._resolve_vuln_id("cve-2026-11099")
        assert captured["body"]["filter_by"]["value"] == ["CVE-2026-11099"]
        assert out == {"id": "CMOVENPM", "resolved_from_cve": "CVE-2026-11099"}

    def test_vuln_devices_defaults_exclude_retired(self, monkeypatch):
        monkeypatch.setattr(claroty, "_need", lambda *a: None)
        monkeypatch.setattr(
            claroty, "_resolve_vuln_id", lambda v: {"id": "CMOVENPM"},
        )
        captured = {}

        def fake_post(path, body):
            captured["path"] = path
            captured["body"] = body
            return {"count": 279, "devices": [
                {"asset_id": "A1", "device_name": "plc-1",
                 "ip_list": ["10.0.0.1", None], "retired": False},
            ]}

        monkeypatch.setattr(claroty, "_claroty_post", fake_post)
        out = claroty.claroty_vuln_devices("CMOVENPM", limit=5)
        assert captured["body"]["filter_by"] == {
            "field": "retired", "operation": "equals", "value": False,
        }
        assert out["include_retired"] is False
        assert out["total"] == 279
        assert out["devices"][0]["ip"] == ["10.0.0.1"]

    def test_device_filters_compose(self):
        filt = claroty._device_filter_by(
            site="San Diego", purdue="3", category="OT", risk="High,Critical",
            retired=False,
        )
        assert filt["operation"] == "and"
        fields = {o["field"] for o in filt["operands"]}
        assert fields == {
            "site_name", "purdue_level", "device_category", "risk_score", "retired",
        }
        purdue = next(o for o in filt["operands"] if o["field"] == "purdue_level")
        assert purdue["value"] == "Level 3"

    def test_vuln_filters_compose(self):
        filt = claroty._vuln_filter_by(
            severity="Critical,High",
            known_exploited=True,
            published_since="2026-01-01",
            vuln_type="OT",
            unscored=True,
            require_affected=True,
        )
        assert filt["operation"] == "and"
        fields = {o["field"] for o in filt["operands"]}
        assert "is_known_exploited" in fields
        assert "cvss_v3_score" in fields
        assert "adjusted_vulnerability_score_level" in fields

    def test_cve_exposure_dedupes_and_keeps_all_contrib_ids(self, monkeypatch):
        monkeypatch.setattr(claroty, "_need", lambda *a: None)

        def fake_list(cve):
            return {
                "cve_id": cve,
                "vulnerabilities": [
                    {"id": "PLAIN", "name": "CVE-2021-44228",
                     "cve_ids": ["CVE-2021-44228"], "affected_devices_count": 0,
                     "cvss_v3_score": 10.0,
                     "adjusted_vulnerability_score_level": "Critical"},
                    {"id": "LOG4J", "name": "CVE-2021-44228 (Log4j)",
                     "cve_ids": ["CVE-2021-44228"], "affected_devices_count": 339,
                     "cvss_v3_score": 10.0,
                     "adjusted_vulnerability_score_level": "Critical"},
                    {"id": "SSA", "name": "SSA-661247",
                     "cve_ids": ["CVE-2021-44228"], "affected_devices_count": 1,
                     "cvss_v3_score": 10.0,
                     "adjusted_vulnerability_score_level": "Critical"},
                ],
                "total": 3,
            }

        def fake_fetch(vid, include_retired):
            if vid == "PLAIN":
                return {"devices": [], "total": 0}
            if vid == "LOG4J":
                return {"devices": [
                    {"asset_id": "A1", "uid": "u1", "device_name": "host-a",
                     "ip_list": ["1.1.1.1"],
                     "vulnerability_source": "Rapid7",
                     "vulnerability_relevance": "Confirmed"},
                    {"asset_id": "A2", "uid": "u2", "device_name": "host-b",
                     "ip_list": ["1.1.1.2"],
                     "vulnerability_source": "Rapid7"},
                ], "total": 2}
            # Overlap: same uid/asset as A1 from Log4j, different source
            return {"devices": [
                {"asset_id": "A1", "uid": "u1", "device_name": "host-a",
                 "ip_list": ["1.1.1.1"],
                 "vulnerability_source": "Claroty",
                 "vulnerability_relevance": "Confirmed"},
            ], "total": 1}

        monkeypatch.setattr(claroty, "_list_vulns_for_cve", fake_list)
        monkeypatch.setattr(claroty, "_fetch_vuln_devices", fake_fetch)
        out = claroty.claroty_cve_exposure("cve-2021-44228", limit=50)
        assert out["verdict"] == "seen"
        assert out["seen"] is True
        assert out["cve_id"] == "CVE-2021-44228"
        assert out["total_unique_devices"] == 2
        ssa = next(r for r in out["records"] if r["id"] == "SSA")
        assert ssa["devices_fetched"] == 1
        assert ssa["devices_contributed"] == 0
        assert ssa["devices_already_counted"] == 1
        assert ssa["shared_asset_ids"] == ["A1"]
        a1 = next(d for d in out["devices"] if d["asset_id"] == "A1")
        assert a1["contributing_vulnerability_ids"] == ["LOG4J", "SSA"]
        assert a1["vulnerability_source"] == ["Rapid7", "Claroty"]
        assert a1["vulnerability_relevance"] == ["Confirmed"]
        assert out["multi_record_device_count"] == 1
        assert out["multi_record_devices"][0]["vulnerability_source"] == [
            "Rapid7", "Claroty",
        ]
        # Multi-record devices sorted first
        assert out["devices"][0]["asset_id"] == "A1"

    def test_cve_exposure_no_coverage_vs_not_seen(self, monkeypatch):
        monkeypatch.setattr(claroty, "_need", lambda *a: None)
        monkeypatch.setattr(
            claroty, "_list_vulns_for_cve",
            lambda cve: {"vulnerabilities": [], "total": 0},
        )
        gap = claroty.claroty_cve_exposure("CVE-1999-0001")
        assert gap["verdict"] == "no_coverage"
        assert gap["seen"] is False
        assert "CANNOT CONFIRM" in gap["verdict_note"]

        monkeypatch.setattr(
            claroty, "_list_vulns_for_cve",
            lambda cve: {
                "vulnerabilities": [
                    {"id": "X", "name": cve, "cve_ids": [cve],
                     "affected_devices_count": 0},
                ],
                "total": 1,
            },
        )
        monkeypatch.setattr(
            claroty, "_fetch_vuln_devices",
            lambda vid, include_retired: {"devices": [], "total": 0},
        )
        clean = claroty.claroty_cve_exposure("CVE-2020-0001")
        assert clean["verdict"] == "not_seen"
        assert clean["seen"] is False
        assert "Claroty looked" in clean["verdict_note"]

    def test_vuln_devices_multi_match_suggests_cve_exposure(self, monkeypatch):
        monkeypatch.setattr(claroty, "_need", lambda *a: None)
        monkeypatch.setattr(
            claroty, "_list_vulns_for_cve",
            lambda cve: {
                "vulnerabilities": [
                    {"id": "A", "name": cve, "cve_ids": [cve],
                     "affected_devices_count": 0},
                    {"id": "B", "name": f"{cve} (Log4j)", "cve_ids": [cve],
                     "affected_devices_count": 339},
                ],
            },
        )
        out = claroty.claroty_vuln_devices("CVE-2021-44228")
        assert "multiple" in out["error"]
        assert out["suggest"] == "claroty_cve_exposure"
        assert len(out["matches"]) == 2


class TestClarotyBaseUrl:
    def test_dashboard_host_rewritten(self, monkeypatch):
        import _shared
        monkeypatch.setattr(
            _shared, "_env",
            lambda n: {
                "CLAROTY_API_HOST": "https://<your-tenant>.dashboard.claroty.com",
            }.get(n),
        )
        assert _shared._claroty_base() == "https://api.claroty.com"

    def test_api_host_unchanged(self, monkeypatch):
        import _shared
        monkeypatch.setattr(
            _shared, "_env",
            lambda n: {"CLAROTY_API_HOST": "https://eu.api.claroty.com"}.get(n),
        )
        assert _shared._claroty_base() == "https://eu.api.claroty.com"


class TestClarotyConnectivity:
    def test_check_connectivity_ok(self, monkeypatch):
        monkeypatch.setattr(claroty, "_need", lambda *a: None)
        monkeypatch.setattr(claroty, "_env", lambda n: "tok" if "TOKEN" in n else "https://api.claroty.com")
        monkeypatch.setattr(claroty, "_claroty_base", lambda: "https://api.claroty.com")
        monkeypatch.setattr(
            claroty, "_claroty_post",
            lambda path, body: {"count": 40611, "devices": [{"asset_id": "X"}]},
        )
        out = claroty.claroty_check_connectivity()
        assert out["ok"] is True
        assert out["device_inventory_total"] == 40611
        assert out["api_host"] == "https://api.claroty.com"


class TestRapid7CveFilter:
    def test_cve_id_redirects_to_nvd(self, monkeypatch):
        # Set the real environment rather than patching rapid7._env. The guard
        # at the top of rapid7_vuln_search calls _need, which lives in _shared
        # and resolves _env in _shared's namespace, so patching the name that
        # rapid7 imported never reaches it: _need would report the key missing
        # and the function would return that error before the cve_id branch.
        monkeypatch.setenv("RAPID7_API_KEY", "k")
        monkeypatch.setenv("RAPID7_REGION", "us")

        with patch.object(rapid7, "_safe") as safe:
            out = rapid7.rapid7_vuln_search(cve_id="cve-2024-1234", limit=5)

        safe.assert_not_called()
        assert out["found"] is False
        assert out["filter_mode"] == "cve_unsupported"
        assert out["suggest"] == "nvd_cve"
        assert out["vulnerabilities"] == []
