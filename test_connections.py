"""
Quick connectivity test for all cti-feeds sub-servers.

Run:  uv run test_connections.py

Requires KEY_VAULT_URL set (or credentials in env) and az login done.
Tests each vendor with a minimal, low-cost API call and reports pass/fail.
"""

import sys
import os

# Ensure _shared.py is importable from this directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _shared import _env, _get, _post, _safe, _claroty_base, log


def test_shodan():
    """Minimal Shodan test: resolve DNS for a known IP."""
    key = _env("SHODAN_API_KEY")
    if not key:
        return "SKIP", "no credential"
    data = _safe(_get, "https://api.shodan.io/dns/resolve",
                 params={"hostnames": "google.com", "key": key})
    if "error" in data:
        return "FAIL", data.get("detail", data.get("error"))
    return "PASS", f"resolved google.com -> {data.get('google.com')}"


def test_nvd():
    """NVD test: fetch a known CVE (no key required, key just raises rate limit)."""
    headers = {"apiKey": _env("NVD_API_KEY")} if _env("NVD_API_KEY") else {}
    data = _safe(_get, "https://services.nvd.nist.gov/rest/json/cves/2.0",
                 params={"cveId": "CVE-2024-3400"}, headers=headers)
    if "error" in data:
        return "FAIL", data.get("detail", data.get("error"))
    total = data.get("totalResults", 0)
    return ("PASS" if total > 0 else "FAIL",
            f"CVE-2024-3400 found, totalResults={total}")


def test_intel471():
    """Intel 471 Verity test: one-page indicators stream (threat_type=malware)."""
    from intel471_client import (
        STREAM_INDICATORS,
        creds_needed,
        lookback_ms,
        probe_stream,
    )
    if err := creds_needed():
        return "SKIP", "no credential"
    result = probe_stream(
        STREAM_INDICATORS,
        size=1,
        from_ms=lookback_ms(1),
        extra={"threat_type": "malware"},
    )
    if not result.get("ok"):
        detail = result.get("detail", "")
        status = result.get("status", 0)
        if status in (401, 403):
            return "FAIL", f"auth rejected: HTTP {status}"
        return "WARN", f"HTTP {status}: {detail[:200]}"
    return "PASS", f"HTTP 200, count={result.get('count', '?')}, keys={result.get('sample_keys', [])[:6]}"


def test_claroty():
    """Claroty xDome test: fetch one device (OpenAPI POST /api/v1/devices/)."""
    token = _env("CLAROTY_API_TOKEN")
    if not token:
        return "SKIP", "no credential"
    host = _claroty_base()
    import httpx
    from _shared import TIMEOUT
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as c:
            r = c.post(
                f"{host}/api/v1/devices/",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                json={
                    "limit": 1,
                    "offset": 0,
                    "fields": ["asset_id", "device_name", "risk_score", "ip_list"],
                    "include_count": True,
                },
            )
            if r.status_code == 200:
                return "PASS", f"HTTP 200, got device data"
            return "FAIL", f"HTTP {r.status_code}: {r.text[:200]}"
    except Exception as e:
        return "FAIL", str(e)[:200]


def test_rapid7():
    """Rapid7 InsightVM test: simple asset query."""
    key = _env("RAPID7_API_KEY")
    if not key:
        return "SKIP", "no credential"
    region = _env("RAPID7_REGION") or "us"
    import httpx
    from _shared import TIMEOUT
    try:
        with httpx.Client(timeout=TIMEOUT) as c:
            r = c.post(f"https://{region}.api.insight.rapid7.com/vm/v4/integration/assets",
                       headers={"X-Api-Key": key, "Content-Type": "application/json"},
                       json={"size": 1})
            if r.status_code == 200:
                return "PASS", "HTTP 200, asset query works"
            return "FAIL", f"HTTP {r.status_code}: {r.text[:200]}"
    except Exception as e:
        return "FAIL", str(e)[:200]


def test_ics():
    """RapidAPI ICS test: hit the vendors endpoint."""
    key = _env("RAPIDAPI_ICS_KEY")
    host = _env("RAPIDAPI_ICS_HOST")
    if not key or not host:
        return "SKIP", "no credential"
    import httpx
    from _shared import TIMEOUT
    headers = {"X-RapidAPI-Key": key, "X-RapidAPI-Host": host}
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as c:
            r = c.get(f"https://{host}/vendors", headers=headers)
            if r.status_code == 200:
                vendors = r.json().get("result", [])
                return "PASS", f"{len(vendors)} ICS vendors available"
            if r.status_code in (401, 403):
                return "FAIL", f"HTTP {r.status_code}: auth rejected"
            return "WARN", f"HTTP {r.status_code}: {r.text[:150]}"
    except Exception as e:
        return "FAIL", str(e)[:200]


def test_umbrella():
    """Cisco Umbrella: prefer Investigate token; else OAuth → categorize."""
    inv = _env("UMBRELLA_INVESTIGATE_TOKEN")
    key = _env("UMBRELLA_API_KEY")
    secret = _env("UMBRELLA_API_SECRET")
    if not inv and not (key and secret):
        return "SKIP", "no credential"
    import httpx
    from _shared import TIMEOUT
    try:
        with httpx.Client(timeout=TIMEOUT) as c:
            if inv:
                r = c.get(
                    "https://investigate.api.umbrella.com/domains/categorization/example.com",
                    headers={"Authorization": f"Bearer {inv}", "Accept": "application/json"},
                )
                if r.status_code == 200:
                    return "PASS", "investigate token ok, categorize example.com HTTP 200"
                if r.status_code in (401, 403):
                    return "FAIL", f"investigate token HTTP {r.status_code}"
                return "WARN", f"investigate HTTP {r.status_code}: {r.text[:150]}"

            r = c.post(
                "https://api.umbrella.com/auth/v2/token",
                auth=(key, secret),
                data={"grant_type": "client_credentials"},
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if r.status_code != 200:
                return "FAIL", f"token HTTP {r.status_code}: {r.text[:150]}"
            token = r.json().get("access_token")
            if not token:
                return "FAIL", "token response missing access_token"
            r2 = c.get(
                "https://api.umbrella.com/investigate/v2/domains/categorization/example.com",
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            )
            if r2.status_code == 200:
                return "PASS", "oauth ok, categorize example.com HTTP 200"
            if r2.status_code in (401, 403):
                return "FAIL", f"investigate HTTP {r2.status_code}: check key scopes (investigate:read)"
            return "WARN", f"investigate HTTP {r2.status_code}: {r2.text[:150]}"
    except Exception as e:
        return "FAIL", str(e)[:200]


def test_hisac():
    """Health-ISAC via ThreatQuotient: authenticate and query indicators."""
    tq_url = _env("TQ_URL")
    cid = _env("TQ_CLIENT_ID")
    csec = _env("TQ_CLIENT_SECRET")
    if not tq_url or not cid or not csec:
        return "SKIP", "no TQ credentials"
    import httpx
    from _shared import TIMEOUT
    try:
        base = tq_url.rstrip("/")
        c = httpx.Client(timeout=TIMEOUT, follow_redirects=True)
        r = c.post(f"{base}/api/token", auth=(cid, csec),
                   data={"grant_type": "client_credentials"})
        if r.status_code != 200:
            return "FAIL", f"token request HTTP {r.status_code}: {r.text[:150]}"
        token = r.json().get("access_token")
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        r2 = c.get(f"{base}/api/indicators", headers=headers, params={"limit": 1})
        if r2.status_code == 200:
            total = r2.json().get("total", "?")
            return "PASS", f"TQ connected, {total} indicators available"
        return "FAIL", f"indicators query HTTP {r2.status_code}"
    except Exception as e:
        return "FAIL", str(e)[:200]


def test_urlscan():
    """urlscan.io test: search a well-known domain (read-only)."""
    key = _env("URLSCAN_API_KEY")
    if not key:
        return "SKIP", "no credential"
    data = _safe(
        _get,
        "https://urlscan.io/api/v1/search/",
        headers={"API-Key": key, "Accept": "application/json"},
        params={"q": "domain:example.com", "size": 1},
    )
    if "error" in data:
        return "FAIL", data.get("detail", data.get("error"))
    total = data.get("total", 0)
    return "PASS", f"search ok, total={total}"


def test_joesandbox():
    """Joe Sandbox Cloud: check server online (read-only)."""
    key = _env("JOESANDBOX_API_KEY")
    if not key:
        return "SKIP", "no credential"
    base = (_env("JOESANDBOX_API_URL") or "https://www.joesandbox.com/api").rstrip("/")
    data = _safe(
        _post,
        f"{base}/v2/server/online",
        data={"apikey": key},
        headers={"Accept": "application/json", "User-Agent": "CTI-MCPs-test/1.0"},
    )
    if isinstance(data, dict) and data.get("error"):
        return "FAIL", data.get("detail", data.get("error"))
    online = data.get("data", data) if isinstance(data, dict) else data
    return "PASS", f"online={online}"


def test_hybridanalysis():
    """Hybrid Analysis: key/current auth check (read-only; key value ignored)."""
    key = _env("HYBRID_ANALYSIS_API_KEY")
    if not key:
        return "SKIP", "no credential"
    base = (_env("HYBRID_ANALYSIS_API_URL") or "https://hybrid-analysis.com/api/v2").rstrip("/")
    data = _safe(
        _get,
        f"{base}/key/current",
        headers={
            "api-key": key,
            "User-Agent": "Falcon Sandbox",
            "Accept": "application/json",
        },
    )
    if isinstance(data, dict) and data.get("error"):
        return "FAIL", data.get("detail", data.get("error"))
    if not isinstance(data, dict):
        return "FAIL", "unexpected response"
    level = data.get("auth_level_name") or data.get("auth_level")
    return "PASS", f"auth_level={level}"


TESTS = [
    ("Shodan", test_shodan),
    ("NVD", test_nvd),
    ("Intel 471", test_intel471),
    ("Claroty xDome", test_claroty),
    ("Rapid7 InsightVM", test_rapid7),
    ("RapidAPI ICS", test_ics),
    ("Cisco Umbrella", test_umbrella),
    ("Health-ISAC", test_hisac),
    ("urlscan.io", test_urlscan),
    ("Joe Sandbox", test_joesandbox),
    ("Hybrid Analysis", test_hybridanalysis),
]


if __name__ == "__main__":
    print("=" * 60)
    print("cti-feeds connection test")
    print("=" * 60)
    print()

    results = []
    for name, fn in TESTS:
        try:
            status, detail = fn()
        except Exception as e:
            status, detail = "ERROR", str(e)[:200]
        results.append((name, status, detail))
        icon = {"PASS": "+", "FAIL": "X", "SKIP": "-", "WARN": "!", "ERROR": "X"}
        print(f"  [{icon.get(status, '?')}] {name:20s} {status:5s}  {detail}")

    print()
    print("-" * 60)
    passed = sum(1 for _, s, _ in results if s == "PASS")
    failed = sum(1 for _, s, _ in results if s in ("FAIL", "ERROR"))
    skipped = sum(1 for _, s, _ in results if s == "SKIP")
    print(f"  {passed} passed, {failed} failed, {skipped} skipped")
    print()

    sys.exit(1 if failed else 0)
