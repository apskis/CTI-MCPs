"""Intel 471 Verity471 client — stream fetch + record normalization.

Uses api.intel471.cloud with HTTP Basic (client ID + client secret).
Does not use the Titan host (api.intel471.com) or the official verity471 SDK.
"""

from __future__ import annotations

import base64
import json
import re
import time
from html import unescape
from typing import Any, Optional

import httpx

from _shared import TIMEOUT, _env, _need, log

INTEL471_BASE = "https://api.intel471.cloud"
SOURCE_NAME = "Intel471"

# Stream paths (Titan parity)
STREAM_BREACH_ALERT = "/integrations/intel-report/v1/reports/breach-alert/stream"
STREAM_SPOT = "/integrations/intel-report/v1/reports/spot/stream"
STREAM_MALWARE = "/integrations/intel-report/v1/reports/malware/stream"
STREAM_INFO = "/integrations/intel-report/v1/reports/info/stream"
STREAM_INDICATORS = "/integrations/indicators/v1/indicators/stream"
STREAM_WATCHER_ALERTS = "/integrations/watchers/v1/alerts/stream"
# Documented in Intel 471 / ThreatQ Alerts CDF (links.verity_api.href)
WATCHER_ALERT_BY_ID = "/integrations/watchers/v1/alerts"

REPORT_STREAMS = (
    ("spot", STREAM_SPOT),
    ("malware", STREAM_MALWARE),
    ("info", STREAM_INFO),
)

REPORT_DETAIL_PATHS = {
    "breach_alert": "/integrations/intel-report/v1/reports/breach-alert",
    "spot": "/integrations/intel-report/v1/reports/spot",
    "malware": "/integrations/intel-report/v1/reports/malware",
    "info": "/integrations/intel-report/v1/reports/info",
}

# Caps — align with existing MAX_ITEMS / API limits
I471_MAX_PAGE = 1000
I471_MAX_ITEMS = 100
I471_MAX_PAGES = 5
# Breach-alert lookback windows can be a few hundred records; collect the
# full window before newest-first slicing so we don't reverse only the oldest page.
I471_ALERTS_WINDOW_CAP = 1000
I471_ALERTS_MAX_PAGES = 20
DEFAULT_LOOKBACK_DAYS = 7

# API `type` query values for the indicators stream
INDICATOR_TYPE_ALIASES = {
    "ip": "ipv4",
    "ipv4": "ipv4",
    "ipv6": "ipv6",
    "domain": "domain",
    "url": "url",
    "email": "email",
    "file": "file",
    "hash": "file",
    "sha256": "file",
    "sha1": "file",
    "md5": "file",
    "yara": "yara",
}

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_REPORT_UID_RE = re.compile(r"^report--[\w-]+$", re.I)
_WATCHER_HEX_ID_RE = re.compile(r"^[0-9a-f]{24}$", re.I)
_WATCHER_NUMERIC_ID_RE = re.compile(r"^\d{6,}$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))$"
)


def creds_needed() -> Optional[dict]:
    return _need("INTEL471_CLIENT_ID", "INTEL471_CLIENT_SECRET")


def _auth() -> tuple[str, str]:
    return (_env("INTEL471_CLIENT_ID") or "", _env("INTEL471_CLIENT_SECRET") or "")


def lookback_ms(days: int = DEFAULT_LOOKBACK_DAYS) -> int:
    """13-digit unix timestamp in milliseconds for stream `from`."""
    return int((time.time() - days * 86400) * 1000)


def _strip_html(text: Optional[str]) -> str:
    if not text:
        return ""
    return _WS_RE.sub(" ", unescape(_HTML_TAG_RE.sub(" ", text))).strip()


def _portal_url(obj: dict) -> Optional[str]:
    links = obj.get("links") or {}
    portal = links.get("verity_portal") or {}
    return portal.get("href")


def _threat_actors_from_entities(entities: Optional[list]) -> list[str]:
    out = []
    for e in entities or []:
        if not isinstance(e, dict):
            continue
        etype = (e.get("type") or "").lower()
        if etype in ("handle", "threatactor", "threat_actor", "actor"):
            val = e.get("value")
            if val and val not in out:
                out.append(val)
    return out


def normalize_report(raw: dict, threat_type: str = "") -> dict:
    """Map Verity report JSON → project Intel471 record shape."""
    body = _strip_html(raw.get("body"))
    exec_sum = _strip_html(raw.get("executive_summary") or raw.get("executiveSummary"))
    summary_src = exec_sum or body
    # Prefer explicit actor list from Verity info reports when present
    actors = []
    for a in raw.get("actor_subject_of_report") or []:
        if isinstance(a, dict) and a.get("handle"):
            actors.append(a["handle"])
        elif isinstance(a, str):
            actors.append(a)
    for handle in _threat_actors_from_entities(raw.get("entities")):
        if handle not in actors:
            actors.append(handle)
    if raw.get("actor_or_group") and raw["actor_or_group"] not in actors:
        actors.insert(0, raw["actor_or_group"])
    rtype = threat_type or raw.get("type") or ""
    girs = None
    classification = raw.get("classification") or {}
    if isinstance(classification, dict) and classification.get("girs"):
        girs = [
            g.get("path") or g.get("name")
            for g in classification["girs"]
            if isinstance(g, dict)
        ]

    return {
        "uid": raw.get("id") or raw.get("uid"),
        "title": raw.get("title") or raw.get("subject"),
        "summary": summary_src[:800],
        "full_text": (body or exec_sum)[:3000],
        "threat_actor": actors[0] if actors else None,
        "uid_source": SOURCE_NAME,
        "date": raw.get("released_ts") or raw.get("creation_ts") or raw.get("information_ts"),
        "created": raw.get("creation_ts") or raw.get("released_ts"),
        "updated": raw.get("last_updated_ts"),
        "portal_url": _portal_url(raw),
        "threat_type": rtype,
        "actors": actors[:20],
        "entities": [
            {"type": e.get("type"), "value": e.get("value")}
            for e in (raw.get("entities") or [])
            if isinstance(e, dict) and e.get("value")
        ][:50],
        "classification": girs,
        "source": SOURCE_NAME,
    }


def normalize_breach_alert(raw: dict) -> dict:
    """Map Verity breach-alert → alerts shape + named-org fields."""
    victims = raw.get("victims") or []
    victim_names = [
        v.get("name") for v in victims if isinstance(v, dict) and v.get("name")
    ]
    first_victim = victims[0] if victims and isinstance(victims[0], dict) else {}
    industry = None
    industries = first_victim.get("industries") or []
    if industries and isinstance(industries[0], dict):
        industry = industries[0].get("industry")

    conf = raw.get("confidence") or {}
    conf_level = conf.get("level") if isinstance(conf, dict) else conf
    body = _strip_html(raw.get("body"))
    actor = raw.get("actor_or_group")

    return {
        "uid": raw.get("id") or raw.get("uid"),
        "type": "breach_alert",
        "created": raw.get("creation_ts") or raw.get("foundTime") or raw.get("released_ts"),
        "date": raw.get("released_ts") or raw.get("creation_ts"),
        "title": raw.get("title") or raw.get("subject"),
        "victim": victim_names[0] if victim_names else None,
        "victims": victim_names,
        "industry": industry,
        "confidence": conf_level,
        "actor": actor,
        "threat_actor": actor,
        "summary": body[:800],
        "full_text": body[:3000],
        "portal_url": _portal_url(raw),
        "threat_type": "breach_alert",
        "source": SOURCE_NAME,
    }


def _indicator_value(ind_type: Optional[str], data: dict) -> Optional[str]:
    if not data:
        return None
    t = (ind_type or "").lower()
    if t == "url":
        return data.get("url")
    if t == "domain":
        return data.get("domain")
    if t == "email":
        return data.get("email")
    if t in ("ipv4", "ip"):
        ipv4 = data.get("ipv4")
        if isinstance(ipv4, dict):
            return ipv4.get("ip_address") or ipv4.get("address")
        return data.get("ipv4") or data.get("address")
    if t == "file":
        f = data.get("file") or {}
        if isinstance(f, dict):
            return f.get("sha256") or f.get("sha1") or f.get("md5")
    # Fallbacks seen across Verity / Titan shapes
    ipv4 = data.get("ipv4")
    ipv4_val = ipv4.get("ip_address") if isinstance(ipv4, dict) else ipv4
    return (
        data.get("url")
        or data.get("domain")
        or data.get("email")
        or ipv4_val
        or data.get("value")
        or data.get("indicator")
    )


def normalize_indicator(raw: dict) -> dict:
    """Map Verity indicator → project Intel471 indicator shape."""
    data = raw.get("data") or {}
    threat = raw.get("threat") or {}
    threat_data = threat.get("data") or {} if isinstance(threat, dict) else {}
    malware = threat_data.get("malware") or {}
    malware_family_obj = threat_data.get("malware_family") or {}
    activity = raw.get("activity") or {}
    ind_type = raw.get("type")

    family = None
    if isinstance(malware_family_obj, dict):
        family = malware_family_obj.get("name")
    if not family and isinstance(malware, dict):
        family = malware.get("family")

    return {
        "uid": raw.get("id") or raw.get("uid"),
        "value": _indicator_value(ind_type, data if isinstance(data, dict) else {}),
        "type": ind_type,
        "confidence": raw.get("confidence"),
        "threat_type": threat.get("type") if isinstance(threat, dict) else None,
        "malware_family": family,
        "valid_from": activity.get("first_seen_ts") or activity.get("first"),
        "valid_until": activity.get("last_seen_ts") or activity.get("last"),
        "context": (raw.get("description") or "")[:300],
        "source": SOURCE_NAME,
    }


def classify_uid(uid: str) -> str:
    """Classify an Intel 471 identifier for detail routing.

    Returns one of: ``report_uid``, ``watcher_alert_id``, ``unknown``.
    """
    u = (uid or "").strip()
    if _REPORT_UID_RE.match(u):
        return "report_uid"
    if _WATCHER_HEX_ID_RE.match(u) or _WATCHER_NUMERIC_ID_RE.match(u):
        return "watcher_alert_id"
    return "unknown"


def resolve_indicator_type(indicator_type: str = "", value: str = "") -> str:
    """Map caller type aliases / value shape → Verity indicators ``type`` param."""
    itype = (indicator_type or "").lower().strip()
    if itype:
        return INDICATOR_TYPE_ALIASES.get(itype, itype)
    v = (value or "").strip()
    if not v:
        return ""
    if _SHA256_RE.match(v) or _SHA1_RE.match(v) or _MD5_RE.match(v):
        return "file"
    if _IPV4_RE.match(v):
        return "ipv4"
    if "://" in v or v.lower().startswith(("http:", "https:", "tcp:", "udp:")):
        return "url"
    if "@" in v and "." in v.split("@")[-1]:
        return "email"
    if "." in v and " " not in v:
        return "domain"
    return ""


def normalize_watcher_alert(raw: dict) -> dict:
    """Map Verity watcher alert → project detail shape."""
    highlights = []
    for h in raw.get("highlights") or []:
        if isinstance(h, dict):
            field = h.get("field_name") or ""
            for snip in h.get("snippets") or []:
                highlights.append(f"{field}: {snip}" if field else str(snip))
        elif isinstance(h, str):
            highlights.append(h)
    links = raw.get("links") or {}
    api_href = (links.get("verity_api") or {}).get("href")
    portal_href = (links.get("verity_portal") or {}).get("href")
    return {
        "uid": str(raw.get("id")) if raw.get("id") is not None else raw.get("uid"),
        "type": "watcher_alert",
        "threat_type": "watcher_alert",
        "created": raw.get("creation_ts"),
        "date": raw.get("creation_ts"),
        "status": raw.get("status"),
        "source_type": raw.get("source_type"),
        "source_id": raw.get("source_id"),
        "watcher_id": raw.get("watcher_id"),
        "watcher_group_id": raw.get("watcher_group_id"),
        "is_trashed": raw.get("is_trashed"),
        "highlights": highlights[:20],
        "summary": "; ".join(highlights)[:800] if highlights else None,
        "full_text": "; ".join(highlights)[:3000] if highlights else None,
        "portal_url": portal_href,
        "api_url": api_href,
        "source": SOURCE_NAME,
    }


def i471_get(path: str, params: Optional[dict] = None) -> dict:
    """HTTP GET with Verity Basic auth. Returns parsed JSON or error dict."""
    url = f"{INTEL471_BASE}{path}"
    safe_params = {k: v for k, v in (params or {}).items() if v not in (None, "")}
    # Log outbound URL + params only — never auth credentials.
    log.debug("intel471 GET %s params=%s", url, safe_params)
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as c:
            r = c.get(url, params=safe_params, auth=_auth())
            r.raise_for_status()
            return r.json()
    except httpx.HTTPStatusError as e:
        return {
            "error": f"HTTP {e.response.status_code}",
            "detail": e.response.text[:500],
        }
    except httpx.HTTPError as e:
        return {"error": "request failed", "detail": str(e)[:300]}


def stream_pages(
    path: str,
    *,
    from_ms: Optional[int] = None,
    size: int = 25,
    max_pages: int = I471_MAX_PAGES,
    max_items: int = I471_MAX_ITEMS,
    items_key: str = "reports",
    extra_params: Optional[dict] = None,
) -> dict:
    """Page a Verity stream: set `from` once, never send `until`, follow cursor_next.

    Stops when page length < size, cursor is exhausted, or caps are hit.
    """
    size = max(1, min(size, I471_MAX_PAGE, max_items))
    collected: list[dict] = []
    cursor: Optional[str] = None
    total_count: Optional[int] = None
    pages = 0
    last_cursor_next: Optional[str] = None

    while pages < max_pages and len(collected) < max_items:
        params: dict[str, Any] = {"size": size}
        if extra_params:
            params.update({k: v for k, v in extra_params.items() if v not in (None, "")})
        # Set `from` only on the first request; subsequent pages use cursor only.
        if cursor:
            params["cursor"] = cursor
        elif from_ms is not None:
            params["from"] = from_ms
        # Explicitly never send `until`

        data = i471_get(path, params)
        if "error" in data:
            return data

        if total_count is None:
            total_count = data.get("count")
        batch = data.get(items_key) or []
        if not isinstance(batch, list):
            batch = []
        collected.extend(batch)
        pages += 1
        last_cursor_next = data.get("cursor_next")

        if len(batch) < size:
            break
        if not last_cursor_next:
            break
        cursor = last_cursor_next

    return {
        "count": total_count if total_count is not None else len(collected),
        "cursor_next": last_cursor_next,
        "pages": pages,
        items_key: collected[:max_items],
    }


def fetch_indicators(
    *,
    text_filter: str = "",
    indicator_type: str = "",
    limit: int = 25,
    lookback_days: int = DEFAULT_LOOKBACK_DAYS,
    from_ms: Optional[int] = None,
) -> dict:
    """Fetch malware indicators stream and normalize.

    ``from`` filters on ``activity.first_seen_ts`` / ``activity.last_seen_ts``.
    When ``lookback_days <= 0`` and ``from_ms`` is unset, no lower bound is sent
    (needed for IOC value lookups — a 7-day activity window misses most hashes).
    """
    if err := creds_needed():
        return err

    itype = resolve_indicator_type(indicator_type, text_filter)

    extra: dict[str, Any] = {"threat_type": "malware"}
    if text_filter:
        extra["text_filter"] = text_filter
    if itype:
        extra["type"] = itype

    if from_ms is not None:
        start: Optional[int] = from_ms
    elif lookback_days and lookback_days > 0:
        start = lookback_ms(lookback_days)
    else:
        start = None

    raw = stream_pages(
        STREAM_INDICATORS,
        from_ms=start,
        size=min(limit, I471_MAX_PAGE),
        max_items=min(limit, I471_MAX_ITEMS),
        items_key="indicators",
        extra_params=extra,
    )
    if "error" in raw:
        return raw

    indicators = [normalize_indicator(i) for i in (raw.get("indicators") or [])]
    return {
        "total": raw.get("count", len(indicators)),
        "cursor_next": raw.get("cursor_next"),
        "indicators": indicators[:limit],
        "source": SOURCE_NAME,
        "query": {
            "text_filter": text_filter or None,
            "type": itype or None,
            "threat_type": "malware",
            "lookback_days": lookback_days if lookback_days and lookback_days > 0 else None,
            "from_ms": start,
        },
    }


def fetch_reports(
    *,
    query: str = "",
    limit: int = 25,
    lookback_days: int = DEFAULT_LOOKBACK_DAYS,
    from_ms: Optional[int] = None,
    streams: Optional[tuple] = None,
) -> dict:
    """Search spot/malware/info report streams (text_filter) and normalize."""
    if err := creds_needed():
        return err

    start = from_ms if from_ms is not None else lookback_ms(lookback_days)
    extra = {"text_filter": query} if query else {}
    merged: list[dict] = []
    total = 0
    errors = []

    for threat_type, path in (streams or REPORT_STREAMS):
        remaining = limit - len(merged)
        if remaining <= 0:
            break
        raw = stream_pages(
            path,
            from_ms=start,
            size=min(remaining, I471_MAX_PAGE),
            max_items=remaining,
            items_key="reports",
            extra_params=extra,
        )
        if "error" in raw:
            errors.append({"stream": threat_type, **raw})
            continue
        total += raw.get("count") or 0
        for r in raw.get("reports") or []:
            merged.append(normalize_report(r, threat_type=threat_type))

    if not merged and errors:
        return errors[0]

    # Newest first for analyst UX (streams are ascending)
    merged.sort(key=lambda r: r.get("date") or "", reverse=True)
    return {
        "total": total or len(merged),
        "reports": merged[:limit],
        "source": SOURCE_NAME,
        "errors": errors or None,
    }


def _sort_alerts(alerts: list[dict], sort: str) -> list[dict]:
    newest_first = (sort or "newest").lower() not in ("oldest", "asc", "ascending")
    return sorted(
        alerts,
        key=lambda a: a.get("date") or a.get("created") or "",
        reverse=newest_first,
    )


_NEWEST_CURSOR_PREFIX = "i471n1."


def _encode_newest_cursor(
    *,
    offset: int,
    lookback_days: int,
    from_ms: Optional[int],
    text_filter: str,
) -> str:
    """Opaque cursor for newest-first paging over a collected lookback window."""
    payload = {
        "v": 1,
        "offset": max(0, int(offset)),
        "lookback_days": lookback_days,
        "from_ms": from_ms,
        "text_filter": text_filter or "",
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return _NEWEST_CURSOR_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_newest_cursor(cursor: str) -> Optional[dict]:
    if not cursor or not cursor.startswith(_NEWEST_CURSOR_PREFIX):
        return None
    try:
        raw = base64.urlsafe_b64decode(cursor[len(_NEWEST_CURSOR_PREFIX):].encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or data.get("v") != 1:
            return None
        return data
    except (ValueError, json.JSONDecodeError, UnicodeError):
        return None


def _collect_breach_alert_window(
    *,
    from_ms: Optional[int],
    lookback_days: int,
    text_filter: str,
    collect_cap: int,
    page_size: int,
    max_pages: int,
) -> dict:
    """Page the ascending stream until exhausted or caps; return normalized list."""
    start = from_ms if from_ms is not None else lookback_ms(lookback_days)
    raw = stream_pages(
        STREAM_BREACH_ALERT,
        from_ms=start,
        size=page_size,
        max_pages=max_pages,
        max_items=collect_cap,
        items_key="reports",
        extra_params={"text_filter": text_filter} if text_filter else None,
    )
    if "error" in raw:
        return raw

    alerts = [normalize_breach_alert(a) for a in (raw.get("reports") or [])]
    seen = set()
    deduped = []
    for a in alerts:
        key = a.get("title") or a.get("uid")
        if key and key in seen:
            continue
        if key:
            seen.add(key)
        deduped.append(a)
    return {
        "alerts": deduped,
        "total": raw.get("count", len(deduped)),
        "stream_cursor_next": raw.get("cursor_next"),
        "from_ms": start,
    }


def fetch_breach_alerts(
    *,
    limit: int = 25,
    lookback_days: int = DEFAULT_LOOKBACK_DAYS,
    from_ms: Optional[int] = None,
    cursor: str = "",
    text_filter: str = "",
    sort: str = "newest",
) -> dict:
    """Fetch breach-alert stream (Watcher/alert Titan parity) and normalize.

    Streams are ascending (oldest first). When ``sort=newest``, the full
    lookback window is collected (up to ``I471_ALERTS_WINDOW_CAP``), sorted by
    created/date descending, then sliced by ``limit``. ``cursor_next`` is an
    opaque newest-first offset cursor (not the Verity stream cursor).

    When ``sort=oldest``, results follow the stream and ``cursor`` is the
    native Verity ``cursor_next``.
    """
    if err := creds_needed():
        return err

    newest = (sort or "newest").lower() not in ("oldest", "asc", "ascending")
    limit = max(1, min(limit, I471_MAX_ITEMS))

    if newest:
        offset = 0
        decoded = _decode_newest_cursor(cursor) if cursor else None
        if cursor and decoded is None:
            return {
                "error": "invalid_cursor",
                "detail": (
                    "sort=newest expects a cursor returned by a previous "
                    "newest-first intel471_alerts call (prefix i471n1.)"
                ),
            }
        if decoded:
            offset = int(decoded.get("offset") or 0)
            lookback_days = int(decoded.get("lookback_days") or lookback_days)
            if decoded.get("from_ms") is not None:
                from_ms = decoded.get("from_ms")
            text_filter = decoded.get("text_filter") or text_filter

        window = _collect_breach_alert_window(
            from_ms=from_ms,
            lookback_days=lookback_days,
            text_filter=text_filter,
            collect_cap=I471_ALERTS_WINDOW_CAP,
            page_size=min(100, I471_MAX_PAGE),
            max_pages=I471_ALERTS_MAX_PAGES,
        )
        if "error" in window:
            return window

        ranked = _sort_alerts(window["alerts"], "newest")
        page = ranked[offset: offset + limit]
        next_offset = offset + len(page)
        cursor_next = None
        if next_offset < len(ranked):
            cursor_next = _encode_newest_cursor(
                offset=next_offset,
                lookback_days=lookback_days,
                from_ms=window.get("from_ms"),
                text_filter=text_filter,
            )
        return {
            "total": len(ranked),
            "cursor_next": cursor_next,
            "sort": "newest",
            "offset": offset,
            "alerts": page,
            "source": SOURCE_NAME,
            "window_collected": len(ranked),
        }

    # sort=oldest — stream-native ascending order + Verity cursor
    if cursor:
        params: dict[str, Any] = {
            "size": min(limit, I471_MAX_PAGE, I471_MAX_ITEMS),
            "cursor": cursor,
        }
        if text_filter:
            params["text_filter"] = text_filter
        data = i471_get(STREAM_BREACH_ALERT, params)
        if "error" in data:
            return data
        alerts = [normalize_breach_alert(a) for a in (data.get("reports") or [])]
        return {
            "total": data.get("count", len(alerts)),
            "cursor_next": data.get("cursor_next"),
            "sort": "oldest",
            "alerts": alerts[:limit],
            "source": SOURCE_NAME,
            "window_collected": len(alerts),
        }

    window = _collect_breach_alert_window(
        from_ms=from_ms,
        lookback_days=lookback_days,
        text_filter=text_filter,
        collect_cap=min(limit, I471_MAX_ITEMS),
        page_size=min(limit, I471_MAX_PAGE),
        max_pages=I471_MAX_PAGES,
    )
    if "error" in window:
        return window
    alerts = _sort_alerts(window["alerts"], "oldest")
    return {
        "total": window.get("total", len(alerts)),
        "cursor_next": window.get("stream_cursor_next"),
        "sort": "oldest",
        "alerts": alerts[:limit],
        "source": SOURCE_NAME,
        "window_collected": len(alerts),
    }


def fetch_watcher_alert(alert_id: str) -> dict:
    """Fetch a watcher alert by ID (ThreatQ 'Intel 471 Alert <id>' titles)."""
    if err := creds_needed():
        return err
    data = i471_get(f"{WATCHER_ALERT_BY_ID}/{alert_id}", {})
    if "error" in data:
        return data
    shaped = normalize_watcher_alert(data)
    shaped["raw_text"] = shaped.get("full_text")
    return shaped


def _unresolved_id_error(uid: str, id_format: str, tried: list[str]) -> dict:
    return {
        "error": "unresolved_id",
        "id": uid,
        "id_format": id_format,
        "tried_endpoints": tried,
        "hint": (
            "This ID could not be resolved as a Verity report UID or watcher alert. "
            "If it came from a ThreatQ type-15 event title without an embedded ID, "
            "search intel471_reports by the event title instead."
        ),
        "suggest": "intel471_reports",
    }


def _tq_watcher_alert_fallback(uid: str) -> dict:
    """Resolve Titan-era hex watcher IDs via ThreatQ event attributes."""
    try:
        from threatq_server import lookup_i471_alert_event
    except Exception as e:
        return {
            "error": "threatq_fallback_unavailable",
            "detail": type(e).__name__,
            "id": uid,
        }
    return lookup_i471_alert_event(uid)


def fetch_report_detail(uid: str, report_type: str = "") -> dict:
    """Fetch a single report or watcher alert by id.

    - ``report--<uuid>`` → report detail endpoints (spot/malware/info/breach_alert)
    - 24-char hex or long numeric IDs → watcher alert by ID
      (``/integrations/watchers/v1/alerts/{id}``), then ThreatQ type-15
      event attributes for legacy Titan hex UIDs that Verity cannot serve.
    """
    # Watcher / TQ fallbacks do not require Intel 471 creds (TQ-only path).
    uid = (uid or "").strip()
    id_format = classify_uid(uid)

    if id_format == "watcher_alert_id":
        tried = [f"{WATCHER_ALERT_BY_ID}/{uid}"]
        # Prefer Verity when creds exist; skip quietly if not configured.
        if not creds_needed():
            data = fetch_watcher_alert(uid)
            if "error" not in data:
                return data
        # Legacy 24-hex (and numeric) Titan UIDs: content lives on ThreatQ.
        tq = _tq_watcher_alert_fallback(uid)
        if "error" not in tq:
            return tq
        tried.append("threatq:/api/events?title=%{id}%")
        err = _unresolved_id_error(uid, "watcher_alert_id_24hex_or_numeric", tried)
        err["threatq_error"] = tq.get("error")
        err["hint"] = (
            "Verity has no get-by-ID for this watcher alert UID, and ThreatQ "
            "had no matching type-15 event. If the TQ Intel 471 Alerts feed "
            "is upgraded to Verity CDF v2, new alerts will use resolvable IDs."
        )
        return err

    if err := creds_needed():
        return err

    if id_format == "unknown":
        return _unresolved_id_error(
            uid,
            "unknown",
            [],
        )

    # report_uid — existing report paths
    types_to_try = []
    if report_type:
        types_to_try.append(report_type.replace("-", "_"))
    types_to_try.extend(["spot", "malware", "info", "breach_alert"])

    tried = []
    last_err = None
    for rtype in types_to_try:
        path_prefix = REPORT_DETAIL_PATHS.get(rtype)
        if not path_prefix:
            continue
        path = f"{path_prefix}/{uid}"
        tried.append(path)
        data = i471_get(path, {})
        if "error" in data:
            last_err = data
            continue
        shaped = normalize_report(data, threat_type=rtype)
        if rtype == "breach_alert":
            breach = normalize_breach_alert(data)
            shaped.update({
                "victim": breach.get("victim"),
                "victims": breach.get("victims"),
                "confidence": breach.get("confidence"),
                "actor": breach.get("actor"),
            })
        shaped["raw_text"] = shaped.get("full_text")
        return shaped

    # Never return a bare HTTP 404 for analyst-facing detail lookups.
    out = _unresolved_id_error(uid, "report_uid", tried)
    if last_err:
        out["last_error"] = last_err.get("error")
    return out


def probe_stream(path: str, *, size: int = 1, from_ms: Optional[int] = None,
                 extra: Optional[dict] = None) -> dict:
    """One-page probe for connectivity scripts. Returns status metadata only."""
    params: dict[str, Any] = {"size": size}
    if from_ms is not None:
        params["from"] = from_ms
    if extra:
        params.update(extra)
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as c:
            r = c.get(f"{INTEL471_BASE}{path}", params=params, auth=_auth())
            status = r.status_code
            if status != 200:
                return {
                    "status": status,
                    "ok": False,
                    "detail": r.text[:200],
                    "sample_keys": [],
                }
            data = r.json()
            # Prefer reports/indicators list for sample keys
            items = data.get("reports") or data.get("indicators") or []
            sample_keys = sorted(items[0].keys()) if items else sorted(data.keys())
            return {
                "status": status,
                "ok": True,
                "count": data.get("count"),
                "cursor_next_present": bool(data.get("cursor_next")),
                "page_len": len(items) if isinstance(items, list) else 0,
                "sample_keys": sample_keys[:20],
            }
    except httpx.HTTPError as e:
        log.warning("probe failed for %s: %s", path, type(e).__name__)
        return {"status": 0, "ok": False, "detail": str(e)[:200], "sample_keys": []}
