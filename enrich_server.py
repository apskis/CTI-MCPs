"""Cross-vendor enrichment MCP server — fans out an indicator to every
configured source and returns results per-source in a single envelope.

NOT a correlation engine. There is no merged verdict, normalised confidence,
conflict detection, or rollup. You get each source's raw response and must
draw your own conclusions. The value is one call instead of N, with explicit
reporting of which sources were queried, which were skipped, and why.

Data quality note on ThreatQ: a TQ "hit" means the observable appeared in an
ingested feed (H-ISAC, BleepingComputer, etc.). score:null with no threshold
means it is a lead, not a verdict. Always check the source attribution."""

import re
import httpx
from fastmcp import FastMCP
from _shared import _env, _need, _safe, _get, _post, _claroty_base, MAX_ITEMS, TIMEOUT, versioned

mcp = FastMCP("enrich")

_RE_IPV4 = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$"
)
_RE_DOMAIN = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)
_RE_MD5 = re.compile(r"^[a-fA-F0-9]{32}$")
_RE_SHA1 = re.compile(r"^[a-fA-F0-9]{40}$")
_RE_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
_RE_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[a-zA-Z]{2,}$")


def _classify(indicator: str) -> str | None:
    """Return the indicator type or None if it doesn't parse as anything."""
    indicator = indicator.strip()
    if _RE_IPV4.match(indicator):
        return "ip"
    if _RE_SHA256.match(indicator):
        return "sha256"
    if _RE_SHA1.match(indicator):
        return "sha1"
    if _RE_MD5.match(indicator):
        return "md5"
    if _RE_EMAIL.match(indicator):
        return "email"
    if _RE_DOMAIN.match(indicator):
        return "domain"
    return None


def _shodan_enrich(ip: str) -> dict:
    """Full Shodan host lookup — preserves decision-relevant fields."""
    data = _safe(_get, f"https://api.shodan.io/shodan/host/{ip}",
                 params={"key": _env("SHODAN_API_KEY"), "minify": False})
    if "error" in data:
        return data
    services_raw = data.get("data", [])
    services = []
    for s in services_raw[:20]:
        svc = {
            "port": s.get("port"),
            "transport": s.get("transport"),
            "product": s.get("product"),
            "version": s.get("version"),
            "cpe": s.get("cpe", [])[:3],
        }
        if s.get("vulns"):
            svc["vulns"] = list(s["vulns"].keys())[:10] if isinstance(s["vulns"], dict) else list(s["vulns"])[:10]
        ssl = s.get("ssl", {}).get("cert", {})
        if ssl:
            svc["ssl_cn"] = ssl.get("subject", {}).get("CN")
            svc["ssl_issuer"] = ssl.get("issuer", {}).get("O")
        services.append(svc)

    return {
        "ip": data.get("ip_str"),
        "org": data.get("org"),
        "isp": data.get("isp"),
        "asn": data.get("asn"),
        "country": data.get("country_name"),
        "tags": data.get("tags", []),
        "os": data.get("os"),
        "hostnames": data.get("hostnames", [])[:10],
        "last_update": data.get("last_update"),
        "vulns": list(data.get("vulns", {}).keys())[:30] if isinstance(data.get("vulns"), dict) else list(data.get("vulns", []))[:30],
        "services": services,
    }


def _intel471_enrich(indicator: str) -> dict:
    """Intel 471 indicator lookup via Verity stream — validity + context."""
    from intel471_client import fetch_indicators
    # lookback_days=0: no activity-time lower bound (matches intel471_search_indicators)
    return fetch_indicators(text_filter=indicator, limit=10, lookback_days=0)


def _tq_enrich(value: str) -> dict:
    """Search ThreatQuotient for an indicator — preserves source attribution."""
    tq_url = _env("TQ_URL").rstrip("/")
    cid = _env("TQ_CLIENT_ID")
    csec = _env("TQ_CLIENT_SECRET")

    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as c:
            r = c.post(f"{tq_url}/api/token", auth=(cid, csec),
                       data={"grant_type": "client_credentials"})
            r.raise_for_status()
            token = r.json().get("access_token")

            headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
            r2 = c.get(f"{tq_url}/api/indicators", headers=headers,
                       params={"value": value, "limit": 10, "with": "type,sources,tags"})
            r2.raise_for_status()
            data = r2.json()
    except Exception as e:
        return {"error": f"TQ query failed: {type(e).__name__}"}

    indicators = data.get("data", [])
    return {
        "total": data.get("total", len(indicators)),
        "indicators": [
            {
                "value": ind.get("value"),
                "type": ind.get("type", {}).get("name") if isinstance(ind.get("type"), dict) else ind.get("type_id"),
                "score": ind.get("score"),
                "sources": [s.get("name") for s in (ind.get("sources") or []) if s.get("name")][:8],
                "tags": [t.get("name") for t in (ind.get("tags") or []) if t.get("name")][:5],
                "created": ind.get("created_at"),
                "updated": ind.get("updated_at"),
            }
            for ind in indicators[:10]
        ],
    }


def _claroty_asset_check(ip: str) -> dict:
    """Check if an IP belongs to an OT/IoT asset in Claroty xDome."""
    token = _env("CLAROTY_API_TOKEN")
    base = _claroty_base()
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    body = {
        "limit": 5,
        "offset": 0,
        "fields": [
            "asset_id", "device_name", "device_type", "device_category",
            "manufacturer", "ip_list", "site_name", "purdue_level",
            "risk_score", "criticality",
        ],
        "filter_by": {"field": "ip_list", "operation": "in", "value": [ip]},
    }
    data = _safe(_post, f"{base}/api/v1/devices/", headers=headers, json=body)
    if "error" in data:
        return data
    devices = data.get("devices") or []
    if not devices:
        return {"matched": False, "note": "IP not found in OT/IoT asset inventory"}
    # Keep address shaping aligned with claroty_server (lists, no nulls).
    from claroty_server import _shape_device
    keep = (
        "asset_id", "name", "type", "category", "manufacturer",
        "ip", "mac", "last_known_ip", "ip_is_stale",
        "site", "purdue", "risk", "criticality",
    )
    shaped_devices = []
    for d in devices[:5]:
        shaped = _shape_device(d)
        shaped_devices.append({k: shaped[k] for k in keep if k in shaped})
    return {
        "matched": True,
        "count": len(devices),
        "devices": shaped_devices,
    }


@mcp.tool()
@versioned
def enrich_indicator(indicator: str) -> dict:
    """Fan out a single observable across configured intel sources.

    Returns each source's response in a sources dict, plus a skipped dict
    explaining which sources were not queried and why.

    NOT a correlation engine — no merged verdict, no conflict detection.
    You get raw per-source results and must compare them yourself.

    Supported types: IPv4, domain, MD5, SHA-1, SHA-256, email.
    Sources queried vary by type:
      IP      → Shodan + Intel 471 + ThreatQ + Claroty (asset check)
      Domain  → Intel 471 + ThreatQ
      Hash    → Intel 471 + ThreatQ
      Email   → Intel 471 + ThreatQ

    ThreatQ caveat: a hit means the string appeared in an ingested feed.
    score:null means no scoring was applied. Treat as a lead, not a verdict."""

    indicator = indicator.strip()
    ioc_type = _classify(indicator)

    if ioc_type is None:
        return {
            "error": "Input does not parse as a recognised indicator type",
            "input": indicator,
            "hint": "Expected: IPv4 address, domain, MD5, SHA-1, SHA-256, or email address. "
                    "Check for typos, whitespace, or mixed-case hex.",
            "supported_formats": {
                "ip": "1.2.3.4",
                "domain": "example.com",
                "md5": "32 hex chars",
                "sha1": "40 hex chars",
                "sha256": "64 hex chars",
                "email": "user@domain.tld",
            },
        }

    results: dict = {
        "indicator": indicator,
        "type": ioc_type,
        "sources": {},
        "skipped": {},
    }

    def _record(source: str, payload: dict) -> None:
        """Place successful payloads in sources; move errors to skipped."""
        if isinstance(payload, dict) and "error" in payload:
            reason = payload.get("error")
            detail = payload.get("detail")
            results["skipped"][source] = (
                f"{reason}: {detail}" if detail else str(reason)
            )
            return
        results["sources"][source] = payload

    # Shodan: IPs only
    if _env("SHODAN_API_KEY"):
        if ioc_type == "ip":
            _record("shodan", _shodan_enrich(indicator))
        else:
            results["skipped"]["shodan"] = f"not applicable for type '{ioc_type}' (IP only)"
    else:
        results["skipped"]["shodan"] = "not configured"

    # Intel 471: all types
    if _env("INTEL471_CLIENT_ID") and _env("INTEL471_CLIENT_SECRET"):
        _record("intel471", _intel471_enrich(indicator))
    else:
        results["skipped"]["intel471"] = "not configured"

    # ThreatQ: all types
    if _env("TQ_CLIENT_ID"):
        _record("threatq", _tq_enrich(indicator))
    else:
        results["skipped"]["threatq"] = "not configured"

    # Claroty: IPs only — checks if this is one of our OT/IoT assets
    if _env("CLAROTY_API_TOKEN"):
        if ioc_type == "ip":
            _record("claroty", _claroty_asset_check(indicator))
        else:
            results["skipped"]["claroty"] = f"not applicable for type '{ioc_type}' (IP only)"
    else:
        results["skipped"]["claroty"] = "not configured"

    if not results["sources"] and all(
        v == "not configured" for v in results["skipped"].values()
    ):
        return {"error": "no intel sources configured; set KEY_VAULT_URL or credential env vars"}

    # Remove skipped if empty (all sources queried successfully)
    if not results["skipped"]:
        del results["skipped"]

    return results


if __name__ == "__main__":
    mcp.run()
