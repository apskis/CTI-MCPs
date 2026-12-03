"""urlscan.io MCP server — URL reputation, historical scans, and live submission.

Search existing public (and your private/unlisted) scans, fetch a result by UUID,
submit a URL for a fresh browser scan, or download a stored response body by hash.
Auth is the API-Key header from Key Vault.
"""

from typing import Optional

import httpx
from fastmcp import FastMCP
from _shared import TIMEOUT, _env, _need, _safe, _get, _post, MAX_ITEMS, versioned

mcp = FastMCP("urlscan")

URLSCAN_API = "https://urlscan.io/api/v1"
URLSCAN_RESPONSES = "https://urlscan.io/responses"
# Result requests can be numerous; keep enough to find assets like client.js.
_MAX_REQUESTS = 300
_DEFAULT_RESPONSE_BYTES = 200_000
_MAX_RESPONSE_BYTES = 500_000


def _headers(*, json_body: bool = True) -> dict:
    h = {
        "API-Key": _env("URLSCAN_API_KEY") or "",
        "Accept": "application/json" if json_body else "*/*",
    }
    if json_body:
        h["Content-Type"] = "application/json"
    return h


def _shape_search_hit(hit: dict) -> dict:
    page = hit.get("page") or {}
    task = hit.get("task") or {}
    verdicts = hit.get("verdicts") or {}
    overall = verdicts.get("overall") or {}
    urlscan_v = verdicts.get("urlscan") or {}
    return {
        "uuid": task.get("uuid") or hit.get("_id"),
        "url": task.get("url") or page.get("url"),
        "page_url": page.get("url"),
        "domain": page.get("domain") or task.get("domain"),
        "ip": page.get("ip"),
        "country": page.get("country"),
        "server": page.get("server"),
        "status": page.get("status"),
        "title": page.get("title"),
        "asn": page.get("asn"),
        "asnname": page.get("asnname"),
        "visibility": task.get("visibility"),
        "time": task.get("time"),
        "malicious": overall.get("malicious"),
        "score": overall.get("score"),
        "categories": overall.get("categories") or urlscan_v.get("categories") or [],
        "brands": [b.get("name") for b in (hit.get("brand") or []) if isinstance(b, dict)],
        "result": hit.get("result"),
        "screenshot": hit.get("screenshot"),
        "sort": hit.get("sort"),
    }


def _shape_requests(data: dict) -> list[dict]:
    """Map data.requests → URL + response hash/size so bodies can be fetched."""
    out = []
    for entry in (data.get("requests") or [])[:_MAX_REQUESTS]:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        sha = resp.get("hash")
        out.append({
            "url": req.get("url"),
            "method": req.get("method"),
            "type": req.get("type"),
            "hash": sha,
            "dataLength": resp.get("dataLength") or resp.get("size"),
            "mimeType": resp.get("mimeType"),
            "status": resp.get("status"),
            "remote_ip": (resp.get("remoteIPAddress")
                          or (resp.get("remote") or {}).get("ip")),
        })
    return out


def _shape_result(data: dict) -> dict:
    task = data.get("task") or {}
    page = data.get("page") or {}
    lists = data.get("lists") or {}
    verdicts = data.get("verdicts") or {}
    overall = verdicts.get("overall") or {}
    stats = data.get("stats") or {}
    requests = _shape_requests(data)
    total_requests = len(data.get("requests") or [])

    return {
        "uuid": task.get("uuid"),
        "url": task.get("url"),
        "page_url": page.get("url"),
        "domain": page.get("domain"),
        "ip": page.get("ip"),
        "country": page.get("country"),
        "city": page.get("city"),
        "server": page.get("server"),
        "status": page.get("status"),
        "title": page.get("title"),
        "asn": page.get("asn"),
        "asnname": page.get("asnname"),
        "tlsIssuer": page.get("tlsIssuer"),
        "tlsValidDays": page.get("tlsValidDays"),
        "visibility": task.get("visibility"),
        "time": task.get("time"),
        "report_url": f"https://urlscan.io/result/{task.get('uuid')}/" if task.get("uuid") else None,
        "malicious": overall.get("malicious"),
        "score": overall.get("score"),
        "categories": overall.get("categories") or [],
        "brands": overall.get("brands") or [],
        "stats": {
            "requests": stats.get("requests") or stats.get("resourceStats"),
            "uniqIPs": stats.get("uniqIPs"),
            "uniqCountries": stats.get("uniqCountries"),
            "dataLength": stats.get("dataLength"),
        },
        "domains": (lists.get("domains") or [])[:40],
        "ips": (lists.get("ips") or [])[:40],
        "asns": (lists.get("asns") or [])[:20],
        "certificates": (lists.get("certificates") or [])[:15],
        "hashes": (lists.get("hashes") or [])[:20],
        "urls": (lists.get("urls") or [])[:30],
        "requests_returned": len(requests),
        "requests_total": total_requests,
        "requests": requests,
        "hint": (
            "Find a file's hash in requests[], then call urlscan_response(sha256=hash) "
            "to fetch the stored body."
        ),
    }


@mcp.tool()
@versioned
def urlscan_search(query: str, size: int = 25, search_after: Optional[str] = None) -> dict:
    """Search urlscan.io historical scans (Elasticsearch query syntax).

    Prefer search before submitting a fresh scan. Useful fields:
    - domain:evil.example OR page.domain:evil.example
    - ip:1.2.3.4 OR page.ip:1.2.3.4
    - hash:<sha256> (any HTTP response body)
    - task.url:"https://exact/url"
    - filename:"login" AND page.domain:bank.example
    - date:[now-7d TO now]

    size is capped (default 25). For the next page, pass search_after as the
    comma-joined sort values from the last hit's sort field.
    """
    if err := _need("URLSCAN_API_KEY"):
        return err

    params: dict = {
        "q": query,
        "size": min(max(size, 1), min(MAX_ITEMS, 100)),
    }
    if search_after:
        params["search_after"] = search_after

    data = _safe(_get, f"{URLSCAN_API}/search/", headers=_headers(), params=params)
    if "error" in data:
        return data

    results = [_shape_search_hit(h) for h in (data.get("results") or [])]
    out = {
        "total": data.get("total"),
        "took": data.get("took"),
        "has_more": data.get("has_more"),
        "returned": len(results),
        "query": query,
        "results": results,
    }
    if data.get("search_date_limit_days") is not None:
        out["search_date_limit_days"] = data["search_date_limit_days"]
    if results and results[-1].get("sort") is not None:
        sort = results[-1]["sort"]
        out["next_search_after"] = (
            ",".join(str(x) for x in sort) if isinstance(sort, list) else str(sort)
        )
    return out


@mcp.tool()
@versioned
def urlscan_result(uuid: str) -> dict:
    """Fetch a finished urlscan result by UUID (from search or submit).

    Returns page metadata, verdicts, condensed domain/IP/hash lists, and a
    requests[] list (URL → response.hash / dataLength) so you can identify
    which SHA-256 belongs to a file like client.js, then fetch it with
    urlscan_response. HTTP 404 means the scan is still running or was deleted.
    """
    if err := _need("URLSCAN_API_KEY"):
        return err

    uuid = uuid.strip().rstrip("/")
    data = _safe(_get, f"{URLSCAN_API}/result/{uuid}/", headers=_headers())
    if "error" in data:
        return data
    return _shape_result(data)


@mcp.tool()
@versioned
def urlscan_response(sha256: str, max_bytes: int = _DEFAULT_RESPONSE_BYTES) -> dict:
    """Fetch a stored HTTP response body by SHA-256 from urlscan.io.

    Use the hash from urlscan_result requests[].hash (or lists.hashes). Returns
    UTF-8 text with replacement for non-text bytes, truncated at max_bytes
    (default 200000, hard cap 500000). HTTP 404 means urlscan did not store
    that response body.
    """
    if err := _need("URLSCAN_API_KEY"):
        return err

    digest = sha256.strip().lower()
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        return {"error": "sha256 must be a 64-character hex digest"}

    cap = min(max(int(max_bytes or _DEFAULT_RESPONSE_BYTES), 1), _MAX_RESPONSE_BYTES)
    url = f"{URLSCAN_RESPONSES}/{digest}/"

    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as c:
            r = c.get(url, headers=_headers(json_body=False))
            r.raise_for_status()
            body = r.content
    except httpx.HTTPStatusError as e:
        return {
            "error": f"HTTP {e.response.status_code}",
            "detail": e.response.text[:500],
            "sha256": digest,
        }
    except httpx.HTTPError as e:
        return {"error": "request failed", "detail": str(e)[:300], "sha256": digest}

    truncated = len(body) > cap
    chunk = body[:cap]
    return {
        "sha256": digest,
        "bytes": len(body),
        "returned_bytes": len(chunk),
        "truncated": truncated,
        "content_type": r.headers.get("content-type"),
        "text": chunk.decode("utf-8", "replace"),
    }


@mcp.tool()
@versioned
def urlscan_submit(
    url: str,
    visibility: str = "private",
    tags: Optional[str] = None,
    country: Optional[str] = None,
) -> dict:
    """Submit a URL for a live browser scan on urlscan.io.

    visibility: private (default, only you), unlisted (link-only), or public.
    Prefer private for internal investigations. tags is a comma-separated list
    (max 10). country is an optional ISO 3166-1 alpha-2 scan exit (e.g. us, de).

    Returns a uuid — poll urlscan_result with it after ~10–30 seconds.
    Search first when a recent public scan may already exist.
    """
    if err := _need("URLSCAN_API_KEY"):
        return err

    vis = (visibility or "private").strip().lower()
    if vis not in ("public", "unlisted", "private"):
        return {"error": "visibility must be public, unlisted, or private"}

    body: dict = {"url": url.strip(), "visibility": vis}
    if country:
        body["country"] = country.strip().lower()
    if tags:
        tag_list = [t.strip() for t in tags.split(",") if t.strip()][:10]
        if tag_list:
            body["tags"] = tag_list

    data = _safe(_post, f"{URLSCAN_API}/scan/", headers=_headers(), json=body)
    if "error" in data:
        return data

    return {
        "message": data.get("message"),
        "uuid": data.get("uuid"),
        "url": data.get("url"),
        "visibility": data.get("visibility"),
        "result": data.get("result"),
        "api": data.get("api"),
        "hint": "Wait 10–30s, then call urlscan_result with this uuid.",
    }


if __name__ == "__main__":
    mcp.run()
