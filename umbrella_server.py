"""Cisco Umbrella MCP server — Investigate domain/IP intelligence tools.

Auth (preferred first):
1. Legacy Investigate API token (Investigate → API Keys) →
   https://investigate.api.umbrella.com with a static Bearer token
2. Fallback: Umbrella OAuth2 API key + secret → short-lived Bearer against
   https://api.umbrella.com/investigate/v2

Use when triaging domains/IPs observed in DNS, phishing, or C2.
"""

import time
from typing import Any, Optional
from urllib.parse import quote

import httpx
from fastmcp import FastMCP

from _shared import TIMEOUT, MAX_ITEMS, _env, _safe, _get, versioned

mcp = FastMCP("umbrella")

AUTH_URL = "https://api.umbrella.com/auth/v2/token"
INVESTIGATE_LEGACY = "https://investigate.api.umbrella.com"
INVESTIGATE_V2 = "https://api.umbrella.com/investigate/v2"

_oauth_token: Optional[str] = None
_oauth_expires_at: float = 0.0


def _creds_error() -> Optional[dict]:
    """Require Investigate token OR OAuth key+secret."""
    if _env("UMBRELLA_INVESTIGATE_TOKEN"):
        return None
    if _env("UMBRELLA_API_KEY") and _env("UMBRELLA_API_SECRET"):
        return None
    return {
        "error": "missing credentials: set UMBRELLA_INVESTIGATE_TOKEN "
                 "or UMBRELLA_API_KEY + UMBRELLA_API_SECRET",
    }


def _fetch_oauth_token() -> dict | str:
    """Return an OAuth bearer token string, or an error dict."""
    global _oauth_token, _oauth_expires_at
    now = time.time()
    if _oauth_token and now < (_oauth_expires_at - 60):
        return _oauth_token

    key = _env("UMBRELLA_API_KEY")
    secret = _env("UMBRELLA_API_SECRET")
    if not key or not secret:
        return {"error": "missing credentials: UMBRELLA_API_KEY, UMBRELLA_API_SECRET"}

    try:
        with httpx.Client(timeout=TIMEOUT) as c:
            r = c.post(
                AUTH_URL,
                auth=(key, secret),
                data={"grant_type": "client_credentials"},
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            r.raise_for_status()
            body = r.json()
    except httpx.HTTPStatusError as e:
        return {
            "error": f"HTTP {e.response.status_code}",
            "detail": e.response.text[:500],
        }
    except httpx.HTTPError as e:
        return {"error": "request failed", "detail": str(e)[:300]}

    access = body.get("access_token")
    if not access:
        return {"error": "token response missing access_token", "detail": str(body)[:300]}

    _oauth_token = access
    _oauth_expires_at = now + int(body.get("expires_in") or 3600)
    return _oauth_token


def _auth_and_base() -> tuple[dict, str] | dict:
    """Return (headers, base_url) or an error dict.

    Prefer the dedicated Investigate API token (legacy host). Fall back to
    OAuth against the Cloud Security Investigate v2 API.
    """
    inv = _env("UMBRELLA_INVESTIGATE_TOKEN")
    if inv:
        return (
            {"Authorization": f"Bearer {inv}", "Accept": "application/json"},
            INVESTIGATE_LEGACY,
        )

    tok = _fetch_oauth_token()
    if isinstance(tok, dict):
        return tok
    return (
        {"Authorization": f"Bearer {tok}", "Accept": "application/json"},
        INVESTIGATE_V2,
    )


def _investigate_get(path: str, params: dict | None = None) -> Any:
    auth = _auth_and_base()
    if isinstance(auth, dict) and "error" in auth:
        return auth
    headers, base = auth  # type: ignore[misc]
    return _safe(_get, f"{base}{path}", headers=headers, params=params or {})


def _shape_categorization(domain: str, data: dict) -> dict:
    """Normalize categorize responses (single-domain or bulk-shaped)."""
    entry = data.get(domain) if isinstance(data, dict) and domain in data else data
    if not isinstance(entry, dict):
        return {"domain": domain, "raw": data}

    return {
        "domain": domain,
        "status": entry.get("status"),
        "content_categories": entry.get("content_categories") or entry.get("contentCategories") or [],
        "security_categories": entry.get("security_categories") or entry.get("securityCategories") or [],
    }


def _shape_security(data: dict) -> dict:
    keep = (
        "dga_score", "perplexity", "entropy", "securerank2", "pagerank",
        "asn_score", "prefix_score", "rip_score", "popularity", "geodiversity",
        "geodiversity_normalized", "tld_geodiversity", "geoscore", "ks_test",
        "attack", "threat_type", "found",
    )
    out = {k: data[k] for k in keep if k in data}
    # Cap nested lists that can get huge
    for list_key in ("geodiversity", "geodiversity_normalized", "tld_geodiversity"):
        if isinstance(out.get(list_key), list):
            out[list_key] = out[list_key][:20]
    return out


def _shape_pdns(data: dict, limit: int) -> dict:
    records = data.get("records") or data.get("rrs") or []
    if isinstance(records, dict):
        records = records.get("rrs") or []
    shaped = []
    for rec in records[:min(limit, MAX_ITEMS)]:
        if not isinstance(rec, dict):
            continue
        shaped.append({
            "rrtype": rec.get("rrtype") or rec.get("type"),
            "rrname": rec.get("rrname") or rec.get("name"),
            # Legacy Investigate uses "rr" for the rdata / related name
            "rrdata": (
                rec.get("rrdata") or rec.get("rdata") or rec.get("rr")
                or rec.get("ip")
            ),
            "first_seen": (
                rec.get("firstSeenISO") or rec.get("timeFirstSeen")
                or rec.get("firstSeen") or rec.get("first")
            ),
            "last_seen": (
                rec.get("lastSeenISO") or rec.get("timeLastSeen")
                or rec.get("lastSeen") or rec.get("last")
            ),
            "content_categories": rec.get("contentCategories") or [],
            "security_categories": rec.get("securityCategories") or [],
        })
    return {
        "returned": len(shaped),
        "total_records": data.get("recordCount") or data.get("totalRecords") or len(shaped),
        "records": shaped,
    }


# Investigate /subdomains max page size (API hard cap).
SUBDOMAIN_PAGE_MAX = 100


def _shape_subdomains(data: Any, limit: int) -> dict:
    """Normalize /subdomains/{domain} (list of {name, firstSeen, ...})."""
    if isinstance(data, dict):
        items = data.get("subdomains") or data.get("records") or data.get("data") or []
        if not items and all(isinstance(v, dict) for v in data.values()):
            items = list(data.values())
    elif isinstance(data, list):
        items = data
    else:
        items = []

    shaped = []
    for item in items[:min(limit, SUBDOMAIN_PAGE_MAX)]:
        if isinstance(item, str):
            shaped.append({"name": item})
            continue
        if not isinstance(item, dict):
            continue
        shaped.append({
            "name": item.get("name") or item.get("subdomain") or item.get("domain"),
            "first_seen": (
                item.get("firstSeenISO") or item.get("firstSeen")
                or item.get("timeFirstSeen")
            ),
            "security_categories": item.get("securityCategories") or item.get("security_categories") or [],
        })
    last_name = next(
        (s["name"] for s in reversed(shaped) if s.get("name")),
        None,
    )
    # API has no total count; a full page usually means more exist.
    has_more = len(shaped) >= limit and last_name is not None
    return {
        "returned": len(shaped),
        "has_more": has_more,
        "next_offset_name": last_name if has_more else None,
        "subdomains": shaped,
    }


@mcp.tool()
@versioned
def umbrella_categorize(domain: str) -> dict:
    """Get Cisco Umbrella content and security category labels for a domain.

    Use when triaging a suspicious domain from DNS logs, email, or phishing:
    returns whether Umbrella classifies it as malware/phishing/etc. and its
    content categories (e.g. Business Services, Adult)."""
    if err := _creds_error():
        return err
    domain = domain.strip().lower().rstrip(".")
    if not domain:
        return {"error": "domain is required"}
    data = _investigate_get(f"/domains/categorization/{quote(domain, safe='')}")
    if isinstance(data, dict) and "error" in data:
        return data
    return _shape_categorization(domain, data if isinstance(data, dict) else {"raw": data})


@mcp.tool()
@versioned
def umbrella_security(domain: str) -> dict:
    """Get Umbrella Investigate security features for a domain (DGA score,
    SecureRank, ASN/prefix scores, attack/threat labels when known).

    Use for deeper reputation than categorization alone — useful when deciding
    whether a newly observed domain looks algorithmically generated or tied to
    a known attack."""
    if err := _creds_error():
        return err
    domain = domain.strip().lower().rstrip(".")
    if not domain:
        return {"error": "domain is required"}
    data = _investigate_get(f"/security/name/{quote(domain, safe='')}")
    if isinstance(data, dict) and "error" in data:
        return data
    if not isinstance(data, dict):
        return {"domain": domain, "raw": data}
    return {"domain": domain, **_shape_security(data)}


@mcp.tool()
@versioned
def umbrella_risk_score(domain: str) -> dict:
    """Get Umbrella's risk score for a domain (0–100 style Investigate score).

    Use for a quick numeric risk signal when enriching domains from alerts or
    threat reports."""
    if err := _creds_error():
        return err
    domain = domain.strip().lower().rstrip(".")
    if not domain:
        return {"error": "domain is required"}
    data = _investigate_get(f"/domains/risk-score/{quote(domain, safe='')}")
    if isinstance(data, dict) and "error" in data:
        return data
    if not isinstance(data, dict):
        return {"domain": domain, "raw": data}
    return {
        "domain": domain,
        "risk_score": data.get("risk_score") or data.get("riskScore") or data.get("score"),
        "detail": {k: v for k, v in data.items()
                   if k not in ("risk_score", "riskScore", "score")} or None,
    }


@mcp.tool()
@versioned
def umbrella_subdomains(
    domain: str,
    limit: int = 100,
    offset_name: str = "",
) -> dict:
    """List subdomains observed by Umbrella Investigate under a parent domain.

    Investigate caps each response at 100 records. Numeric offset/page are
    NOT supported — paging uses a name cursor:
      1. Call with limit=100 (default).
      2. If has_more is true, call again with offset_name=next_offset_name
         from the previous response.
      3. Merge pages by subdomain name (dedupe).

    offset_name: pass the last subdomain name from the prior page (or any
    known subdomain) to continue after that name. Empty = start of collection.

    Use for hostname enumeration under an apex domain for hunting/scoping."""
    if err := _creds_error():
        return err
    domain = domain.strip().lower().rstrip(".")
    if not domain:
        return {"error": "domain is required"}
    limit = max(1, min(int(limit or 100), SUBDOMAIN_PAGE_MAX))
    params: dict[str, Any] = {"limit": limit}
    cursor = (offset_name or "").strip()
    if cursor:
        params["offsetName"] = cursor
    data = _investigate_get(
        f"/subdomains/{quote(domain, safe='')}",
        params=params,
    )
    if isinstance(data, dict) and "error" in data:
        return data
    shaped = _shape_subdomains(data, limit)
    return {
        "domain": domain,
        "limit": limit,
        "offset_name": cursor or None,
        **shaped,
    }


@mcp.tool()
@versioned
def umbrella_pdns(
    query: str,
    query_type: str = "domain",
    limit: int = 25,
    offset: int = 0,
) -> dict:
    """Passive DNS from Umbrella Investigate (resource-record history).

    query_type:
      - domain — A/AAAA/CNAME/etc history for a domain name (/pdns/name)
      - ip — domains historically resolving to an IP (/pdns/ip)

    Paginate with limit + offset (0-based index into the collection).
    This is NOT a subdomain listing — use umbrella_subdomains for that
    (subdomains page via offset_name, not numeric offset).

    Use to pivot from a bad domain to co-hosted IPs, or from a suspicious IP
    to other domains sharing that infrastructure."""
    if err := _creds_error():
        return err
    query = query.strip().lower().rstrip(".")
    if not query:
        return {"error": "query is required"}
    qtype = (query_type or "domain").strip().lower()
    if qtype not in ("domain", "ip"):
        return {"error": "query_type must be 'domain' or 'ip'"}

    limit = max(1, min(int(limit or 25), MAX_ITEMS))
    offset = max(0, int(offset or 0))

    # Legacy Investigate: /pdns/name/{domain} = RR history for the name;
    # /pdns/domain/{domain} is a different pivot (names pointing at domain).
    path = (
        f"/pdns/name/{quote(query, safe='')}"
        if qtype == "domain"
        else f"/pdns/ip/{quote(query, safe='')}"
    )
    data = _investigate_get(path, params={"limit": limit, "offset": offset})
    if isinstance(data, dict) and "error" in data:
        return data
    if not isinstance(data, dict):
        return {"query": query, "query_type": qtype, "raw": data}
    shaped = _shape_pdns(data, limit)
    has_more = shaped["returned"] >= limit
    return {
        "query": query,
        "query_type": qtype,
        "limit": limit,
        "offset": offset,
        "has_more": has_more,
        "next_offset": (offset + shaped["returned"]) if has_more else None,
        **shaped,
    }


if __name__ == "__main__":
    mcp.run()
