"""Intel 471 MCP server — indicator, report, and alert tools.

Uses the Intel 471 Verity471 API (api.intel471.cloud) with HTTP Basic
(client ID + client secret). Streams replace Titan /v1 search endpoints.
"""

from fastmcp import FastMCP
from _shared import versioned

from intel471_client import (
    fetch_breach_alerts,
    fetch_indicators,
    fetch_report_detail,
    fetch_reports,
    creds_needed,
)

mcp = FastMCP("intel471")


@mcp.tool()
@versioned
def intel471_search_indicators(
    indicator: str,
    indicator_type: str = "",
    limit: int = 25,
    lookback_days: int = 0,
) -> dict:
    """Look up an IP, domain, URL, or file hash in Intel 471's malware
    intelligence (IOC stream). Returns confidence, associated malware family,
    threat type, and context. Optionally filter by type: 'file', 'domain',
    'url', 'ip'/'ipv4' (aliases sha256/md5/sha1 map to 'file'). Uses Verity
    indicators stream with threat_type=malware.

    lookback_days filters on activity.first_seen_ts / last_seen_ts. Default 0
    means no lower bound (recommended for IOC lookups — a short window misses
    most published hashes). Pass a positive value to bound the activity window.

    Use this to establish whether an observable is tied to known criminal
    infrastructure."""
    if err := creds_needed():
        return err
    return fetch_indicators(
        text_filter=indicator,
        indicator_type=indicator_type,
        limit=limit,
        lookback_days=lookback_days,
    )


@mcp.tool()
@versioned
def intel471_reports(
    query: str,
    limit: int = 25,
    lookback_days: int = 7,
) -> dict:
    """Free text search across Intel 471 finished intelligence reports
    (spot, malware, and info report streams). Returns titles, dates,
    summaries, actors, portal URLs, and entities. Use when you need
    adversary context or want to check coverage on a campaign or actor."""
    if err := creds_needed():
        return err
    return fetch_reports(query=query, limit=limit, lookback_days=lookback_days)


@mcp.tool()
@versioned
def intel471_report_detail(uid: str, report_type: str = "") -> dict:
    """Fetch a single Intel 471 report or watcher alert by ID.

    - Verity report UIDs starting with 'report--' → report detail endpoints.
    - 24-char hex IDs (from ThreatQ 'Intel 471 Alert <id>' titles) and long
      numeric watcher alert IDs → Verity watcher alert by ID, then ThreatQ
      type-15 event attributes (legacy Titan UIDs have no Verity get-by-ID).

    Optionally pass report_type for report UIDs: 'spot', 'malware', 'info',
    or 'breach_alert'. If the ID cannot be resolved, returns a structured
    error (not a bare 404) suggesting intel471_reports by title."""
    if err := creds_needed():
        return err
    return fetch_report_detail(uid, report_type=report_type)


@mcp.tool()
@versioned
def intel471_alerts(
    limit: int = 25,
    cursor: str = "",
    lookback_days: int = 7,
    sort: str = "newest",
) -> dict:
    """Retrieve Intel 471 breach alerts (Verity breach-alert stream).
    Returns victim orgs, actors, confidence, and report bodies flagged as
    compromise activity.

    sort defaults to 'newest': collects the full lookback window (cap 1000),
    sorts by created descending, then applies limit. cursor_next is an opaque
    newest-first offset cursor — pass it back for the next page in that order.
    Pass sort='oldest' for stream-native ascending order (Verity cursor).

    Use for a daily sweep of what Intel 471 flagged."""
    if err := creds_needed():
        return err
    return fetch_breach_alerts(
        limit=limit,
        cursor=cursor,
        lookback_days=lookback_days,
        sort=sort,
    )


if __name__ == "__main__":
    mcp.run()
