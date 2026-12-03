"""ThreatQuotient MCP server — queries the full TQ indicator and event library.

ThreatQuotient ingests multiple intel feeds including H-ISAC (source_id=16),
Intel 471, and others. Responses include source attribution so you can see
where each indicator originated.
"""

import re
import time
from typing import Optional

from fastmcp import FastMCP
from _shared import (
    _env,
    _need,
    _reload_secrets,
    log,
    TIMEOUT,
    MAX_ITEMS,
    versioned,
)

import httpx

mcp = FastMCP("threatq")

_TQ_TOKEN: Optional[str] = None
_TQ_TYPE_CACHE: Optional[dict] = None

# Filtered indicator queries are slow server-side; use a longer read timeout.
_TQ_FILTERED_TIMEOUT = httpx.Timeout(90.0, connect=15.0)
_TQ_CHUNK = 8

# ThreatQ type-15 titles: "Intel 471 Alert <id> [Type: X]" or a bare report title.
_I471_TITLE_RE = re.compile(
    r"^Intel\s+471\s+Alert\s+([0-9a-fA-F]{24}|\d+)\s*(?:\[\s*Type:\s*([^\]]+?)\s*\])?\s*$",
    re.I,
)


def _tq_authenticate(*, force: bool = False) -> Optional[str]:
    """Get an OAuth2 bearer token from ThreatQuotient. Caches in module.

    Pass force=True to drop a cached token (e.g. after HTTP 401) and fetch again.
    """
    global _TQ_TOKEN
    if force:
        _TQ_TOKEN = None
    if _TQ_TOKEN:
        return _TQ_TOKEN

    base = _env("TQ_URL").rstrip("/")
    client_id = _env("TQ_CLIENT_ID")
    client_secret = _env("TQ_CLIENT_SECRET")

    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as c:
            r = c.post(f"{base}/api/token",
                       auth=(client_id, client_secret),
                       data={"grant_type": "client_credentials"})
            r.raise_for_status()
            _TQ_TOKEN = r.json().get("access_token")
            return _TQ_TOKEN
    except Exception as e:
        log.warning("TQ auth failed: %s", type(e).__name__)
        return None


def _tq_headers(token: Optional[str] = None) -> dict:
    tok = token if token is not None else _tq_authenticate()
    return {
        "Authorization": f"Bearer {tok}",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }


def _tq_base() -> str:
    return _env("TQ_URL").rstrip("/")


def _tq_request_get(
    path: str,
    *,
    params: Optional[dict] = None,
    timeout: httpx.Timeout = TIMEOUT,
) -> dict:
    """GET JSON from ThreatQ. On 401, reload vault secrets, refresh token, retry once.

    Long-lived MCP processes cache the OAuth bearer; without a 401 refresh the
    server keeps sending an expired token until restart. TimeoutExceptions are
    re-raised so callers can apply their own backoff.
    """
    url = f"{_tq_base()}{path}"
    for auth_attempt in range(2):
        token = _tq_authenticate(force=(auth_attempt == 1))
        if not token:
            return {"error": "ThreatQuotient authentication failed"}
        try:
            with httpx.Client(timeout=timeout, follow_redirects=True) as c:
                r = c.get(url, headers=_tq_headers(token), params=params or {})
                if r.status_code == 401 and auth_attempt == 0:
                    log.warning(
                        "TQ HTTP 401 on %s; reloading secrets and refreshing token",
                        path,
                    )
                    _reload_secrets()
                    # Next loop iteration calls _tq_authenticate(force=True).
                    continue
                r.raise_for_status()
                data = r.json()
                return data if isinstance(data, dict) else {"data": data}
        except httpx.TimeoutException:
            raise
        except httpx.HTTPStatusError as e:
            out = {
                "error": f"HTTP {e.response.status_code}",
                "detail": e.response.text[:300],
            }
            if e.response.status_code in (401, 403):
                out["credential_reloaded"] = auth_attempt > 0
            return out
        except httpx.HTTPError as e:
            return {"error": "request failed", "detail": str(e)[:300]}
    return {
        "error": "HTTP 401",
        "detail": "unauthorized after token refresh",
        "credential_reloaded": True,
    }


def _resolve_type_id(type_name: str) -> Optional[int]:
    """Resolve an indicator type name (e.g. 'IP Address') to its numeric type_id.

    TQ's /api/indicators endpoint requires a numeric type_id for filtering.
    Passing the string name causes a 500.
    """
    global _TQ_TYPE_CACHE
    if _TQ_TYPE_CACHE is None:
        try:
            data = _tq_request_get("/api/indicator/types")
            if "error" in data:
                log.warning("Failed to fetch TQ indicator types: %s", data.get("error"))
                _TQ_TYPE_CACHE = {}
            else:
                types_list = data.get("data", data) if isinstance(data, dict) else data
                if isinstance(types_list, list):
                    _TQ_TYPE_CACHE = {
                        t["name"].lower(): t["id"]
                        for t in types_list
                        if isinstance(t, dict) and "name" in t and "id" in t
                    }
                else:
                    _TQ_TYPE_CACHE = {}
        except Exception as e:
            log.warning("Failed to fetch TQ indicator types: %s", e)
            _TQ_TYPE_CACHE = {}

    return _TQ_TYPE_CACHE.get(type_name.lower())


def parse_i471_event_title(title: str) -> dict:
    """Extract Intel 471 fields from a ThreatQ type-15 event title."""
    title = (title or "").strip()
    m = _I471_TITLE_RE.match(title)
    if m:
        return {
            "i471_id": m.group(1),
            "i471_alert_type": (m.group(2) or "").strip() or None,
            "lookup_hint": "report_detail",
        }
    return {
        "i471_id": None,
        "i471_alert_type": None,
        "lookup_hint": "reports_search_by_title",
    }


def _attr_map(attributes: list) -> dict:
    """Collapse TQ event attributes into a name → value (or list) map."""
    out: dict = {}
    for a in attributes or []:
        if not isinstance(a, dict):
            continue
        name = a.get("name") or a.get("key")
        if not name:
            continue
        val = a.get("value")
        if name in out:
            prev = out[name]
            if isinstance(prev, list):
                prev.append(val)
            else:
                out[name] = [prev, val]
        else:
            out[name] = val
    return out


def lookup_i471_alert_event(alert_id: str) -> dict:
    """Resolve a Titan-era Intel 471 alert ID via ThreatQ type-15 event attributes.

    Verity has no get-by-ID for legacy 24-hex watcher UIDs; TQ already stores the
    alert body as event attributes. Uses title wildcard match (``%{id}%``).
    """
    if err := _need("TQ_URL", "TQ_CLIENT_ID", "TQ_CLIENT_SECRET"):
        return err

    alert_id = (alert_id or "").strip()
    if not alert_id:
        return {"error": "empty alert id"}

    params = {
        "title": f"%{alert_id}%",
        "limit": 10,
        "with": "type,tags,attributes",
        "sort": "-created_at",
    }
    try:
        data = _tq_request_get(
            "/api/events", params=params, timeout=_TQ_FILTERED_TIMEOUT,
        )
    except httpx.TimeoutException as e:
        return {"error": "request failed", "detail": str(e)[:300]}
    if "error" in data:
        return data

    events = data.get("data") or []
    if not isinstance(events, list):
        events = []

    chosen = None
    for ev in events:
        title = ev.get("title") or ""
        attrs = _attr_map(ev.get("attributes") or [])
        uid_attr = str(attrs.get("UID") or "")
        if uid_attr == alert_id or alert_id in title:
            chosen = (ev, attrs)
            if uid_attr == alert_id:
                break
    if not chosen:
        return {
            "error": "not_found_in_threatq",
            "id": alert_id,
            "hint": "No ThreatQ type-15 event matched this Intel 471 alert UID.",
        }

    ev, attrs = chosen
    parsed = parse_i471_event_title(ev.get("title") or "")
    summary_bits = []
    for key in (
        "Message Text", "Victim", "Source", "Channel Name", "Channel URL",
        "Confidence Level", "Event Type",
    ):
        if attrs.get(key):
            summary_bits.append(f"{key}: {attrs[key]}")

    portal = (
        attrs.get("Intel 471 Breach Alert Link")
        or attrs.get("Portal URL")
        or None
    )

    body = attrs.get("Message Text") or attrs.get("Source") or ""
    if isinstance(body, list):
        body = "; ".join(str(x) for x in body)

    return {
        "uid": alert_id,
        "type": "watcher_alert",
        "threat_type": "watcher_alert",
        "title": ev.get("title"),
        "tq_event_id": ev.get("id"),
        "created": ev.get("created_at") or ev.get("happened_at"),
        "date": ev.get("happened_at") or ev.get("created_at"),
        "i471_id": parsed.get("i471_id") or alert_id,
        "i471_alert_type": parsed.get("i471_alert_type") or attrs.get("Event Type"),
        "status": attrs.get("Status"),
        "watcher_group": attrs.get("Watcher Group Name"),
        "victim": attrs.get("Victim"),
        "confidence": attrs.get("Confidence Level") or attrs.get("Confidence"),
        "portal_url": portal,
        "summary": "; ".join(str(s) for s in summary_bits)[:800] or None,
        "full_text": str(body)[:3000] or None,
        "raw_text": str(body)[:3000] or None,
        "attributes": attrs,
        "tags": [t.get("name") for t in (ev.get("tags") or []) if isinstance(t, dict) and t.get("name")][:10],
        "resolved_via": "threatq_event_attributes",
        "source": "ThreatQ",
        "note": (
            "Legacy Titan watcher alert UID — resolved from ThreatQ event attributes "
            "because Verity has no get-by-ID for these IDs. Upgrade the TQ Intel 471 "
            "Alerts feed to Verity CDF v2 for native IDs."
        ),
    }


def _shape_indicator(ind: dict) -> dict:
    return {
        "id": ind.get("id"),
        "value": ind.get("value"),
        "type": ind.get("type", {}).get("name") if isinstance(ind.get("type"), dict) else ind.get("type_id"),
        "score": ind.get("score"),
        "status": ind.get("status", {}).get("name") if isinstance(ind.get("status"), dict) else ind.get("status_id"),
        "created": ind.get("created_at"),
        "sources": [s.get("name") for s in (ind.get("sources") or []) if s.get("name")][:5],
        "tags": [t.get("name") for t in (ind.get("tags") or []) if t.get("name")][:10],
    }


def _tq_get_indicators(params: dict, *, timeout: httpx.Timeout) -> dict:
    """GET /api/indicators with 401 token refresh and one timeout backoff retry."""
    last_err: Optional[Exception] = None
    for attempt in range(2):
        try:
            return _tq_request_get("/api/indicators", params=params, timeout=timeout)
        except httpx.TimeoutException as e:
            last_err = e
            log.warning("TQ indicators timed out (attempt %d): %s", attempt + 1, type(e).__name__)
            if attempt == 0:
                time.sleep(1.5 * (attempt + 1))
                continue
            return {"error": "request failed", "detail": str(e)[:300]}
    return {"error": "request failed", "detail": str(last_err)[:300] if last_err else "timeout"}


@mcp.tool()
@versioned
def tq_search_indicator(value: str, limit: int = 25, offset: int = 0) -> dict:
    """Search for an indicator (IP, domain, hash, URL, email) in ThreatQuotient.
    TQ ingests H-ISAC, Intel 471, and other feeds. Results include source
    attribution showing where the match originated. Supports pagination via
    offset. Use to check whether any intel source has reported an observable."""
    if err := _need("TQ_URL", "TQ_CLIENT_ID", "TQ_CLIENT_SECRET"):
        return err

    params = {
        "value": value,
        "limit": min(limit, MAX_ITEMS),
        "offset": offset,
        "with": "type,sources,tags",
    }

    try:
        data = _tq_request_get("/api/indicators", params=params)
    except httpx.TimeoutException as e:
        return {"error": "request failed", "detail": str(e)[:300]}
    if "error" in data:
        return data

    indicators = data.get("data", data) if isinstance(data, dict) else data
    if not isinstance(indicators, list):
        indicators = [indicators] if isinstance(indicators, dict) else []

    total = data.get("total", len(indicators)) if isinstance(data, dict) else len(indicators)

    return {
        "query": value,
        "total": total,
        "offset": offset,
        "count": len(indicators),
        "indicators": [
            {
                "id": ind.get("id"),
                "value": ind.get("value"),
                "type": ind.get("type", {}).get("name") if isinstance(ind.get("type"), dict) else ind.get("type_id"),
                "score": ind.get("score"),
                "status": ind.get("status", {}).get("name") if isinstance(ind.get("status"), dict) else ind.get("status_id"),
                "created": ind.get("created_at"),
                "updated": ind.get("updated_at"),
                "sources": [s.get("name") for s in (ind.get("sources") or []) if s.get("name")][:5],
                "tags": [t.get("name") for t in (ind.get("tags") or []) if t.get("name")][:10],
            }
            for ind in indicators[:limit]
        ],
    }


@mcp.tool()
@versioned
def tq_recent_indicators(
    indicator_type: str = "",
    limit: int = 25,
    offset: int = 0,
) -> dict:
    """Get indicators from ThreatQuotient sorted newest first.
    Source attribution is included per indicator. Optionally filter by type:
    'IP Address', 'FQDN', 'URL', 'MD5', 'SHA-256', 'Email Address', 'CVE', etc.
    Supports pagination via offset.

    Data quality caveat: TQ ingests article scrapers (RSS Feed Reader,
    BleepingComputer, etc.) that extract IP strings from blog posts. A hit with
    score:null means 'appeared in a feed', not 'is malicious'. Check sources."""
    if err := _need("TQ_URL", "TQ_CLIENT_ID", "TQ_CLIENT_SECRET"):
        return err

    want = min(limit, MAX_ITEMS)
    type_id = None
    if indicator_type:
        type_id = _resolve_type_id(indicator_type)
        if type_id is None:
            return {
                "error": f"Unknown indicator type: '{indicator_type}'",
                "hint": "Use tq_recent_indicators() with no type to see available type names in results, "
                        "or try: 'IP Address', 'FQDN', 'URL', 'MD5', 'SHA-256', 'Email Address', 'CVE'",
            }

    # Filtered type_id queries time out at larger page sizes; page in chunks.
    filtered = type_id is not None
    timeout = _TQ_FILTERED_TIMEOUT if filtered else TIMEOUT
    chunk = _TQ_CHUNK if filtered else want

    collected: list[dict] = []
    total = None
    page_offset = offset
    while len(collected) < want:
        page_limit = min(chunk, want - len(collected))
        params: dict = {
            "limit": page_limit,
            "offset": page_offset,
            "sort": "-created_at",
            "with": "type,sources,tags",
        }
        if type_id is not None:
            params["type_id"] = type_id

        data = _tq_get_indicators(params, timeout=timeout)
        if "error" in data:
            return data

        batch = data.get("data", []) if isinstance(data, dict) else []
        if not isinstance(batch, list):
            batch = []
        if total is None:
            total = data.get("total", len(batch)) if isinstance(data, dict) else len(batch)
        collected.extend(batch)
        if len(batch) < page_limit:
            break
        page_offset += len(batch)

    return {
        "total": total if total is not None else len(collected),
        "offset": offset,
        "type_filter": indicator_type or None,
        "indicators": [_shape_indicator(ind) for ind in collected[:want]],
    }


@mcp.tool()
@versioned
def tq_events(
    limit: int = 25,
    offset: int = 0,
    type_id: int = 0,
) -> dict:
    """Get ThreatQuotient events (intel reports, campaigns, sightings).

    Known event types (pass as type_id to filter):
      14 = Splunk sighting (indicator observed in our environment — high value)
      15 = Intel 471 alert (pointer to I471, title only, description stripped)

    Type 14 sightings include Match Count, First/Last Seen, and a deep link to
    Splunk ES. Use type_id=14 to retrieve these directly instead of paging
    through the full event list.

    Intel 471 alerts (type 15) arrive with description stripped. Titles are
    either 'Intel 471 Alert <id> [Type: X]' (use intel471_report_detail with
    i471_id) or a full report title with no ID (use intel471_reports by title).
    Each type-15 event includes i471_id, i471_alert_type, and lookup_hint.

    Supports pagination via offset. Sorted newest first."""
    if err := _need("TQ_URL", "TQ_CLIENT_ID", "TQ_CLIENT_SECRET"):
        return err

    params: dict = {
        "limit": min(limit, MAX_ITEMS),
        "offset": offset,
        "sort": "-created_at",
        "with": "type,tags",
    }
    if type_id:
        params["type_id"] = type_id

    try:
        data = _tq_request_get("/api/events", params=params)
    except httpx.TimeoutException as e:
        return {"error": "request failed", "detail": str(e)[:300]}
    if "error" in data:
        return data

    events = data.get("data", []) if isinstance(data, dict) else []
    total = data.get("total", len(events)) if isinstance(data, dict) else len(events)

    EVENT_TYPE_NAMES = {14: "Splunk Sighting", 15: "Intel 471 Alert"}

    shaped = []
    for ev in events[:limit]:
        ev_type_id = ev.get("type_id") or (
            ev.get("type", {}).get("id") if isinstance(ev.get("type"), dict) else None
        )
        item = {
            "id": ev.get("id"),
            "title": ev.get("title"),
            "type_id": ev_type_id,
            "type_name": (
                ev.get("type", {}).get("name") if isinstance(ev.get("type"), dict)
                else EVENT_TYPE_NAMES.get(ev.get("type_id"), f"type_{ev.get('type_id')}")
            ),
            "created": ev.get("created_at"),
            "description": (ev.get("description") or "")[:800],
            "tags": [t.get("name") for t in (ev.get("tags") or []) if t.get("name")][:10],
        }
        if ev_type_id == 15 or type_id == 15:
            item.update(parse_i471_event_title(ev.get("title") or ""))
        shaped.append(item)

    return {
        "total": total,
        "offset": offset,
        "type_filter": type_id or None,
        "events": shaped,
    }


if __name__ == "__main__":
    mcp.run()
