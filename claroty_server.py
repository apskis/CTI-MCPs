"""Claroty xDome MCP server — OT/IoT device and vulnerability tools.

Queries the Claroty xDome API for device inventory and vulnerability data.
Aligned with xDome API 1.0.0 (Bearer auth, trailing-slash POST paths).
"""

from __future__ import annotations

import re
from typing import Any, Optional

from fastmcp import FastMCP
from _shared import (
    SERVER_VERSION,
    _env,
    _need,
    _safe,
    _post,
    _claroty_base,
    _reload_secrets,
    log,
    versioned,
)

mcp = FastMCP("claroty")

CLAROTY_PAGE = 50
# Credential sources (do not hardcode secrets): env CLAROTY_API_TOKEN, or
# Azure Key Vault secret claroty-api-token via KEY_VAULT_URL.
CLAROTY_CRED_HINT = (
    "Claroty rejected the API credential; rotate the xDome token in "
    "Azure Key Vault secret 'claroty-api-token' (or env CLAROTY_API_TOKEN / "
    ".env). KEY_VAULT_URL loads vault secrets at startup. Confirm the token "
    "was created under Admin Settings > User Management and that this "
    "network is allowed to reach the tenant API host."
)

# xDome's affected_devices_count excludes retired assets (verified live:
# CVE-2026-11099 → count 279; join with retired=false → 279; retired=true → 10).
AFFECTED_COUNT_INCLUDES_RETIRED = False

DEVICE_FIELDS = [
    "asset_id", "uid", "device_name", "device_type", "device_category",
    "manufacturer", "model", "os_name", "os_version", "serial_number",
    "ip_list", "mac_list", "site_name", "purdue_level",
    "risk_score", "criticality", "labels", "retired",
]

VULN_FIELDS = [
    # "id" is the opaque xDome vulnerability key (e.g. CMOVENPM) required by
    # POST /api/v1/vulnerabilities/{id}/devices — not the CVE string.
    "id", "name", "cve_ids", "cvss_v3_score", "cvss_v3_vector_string",
    "description", "published_date", "is_known_exploited", "source_name",
    "sources", "source_url",
    "affected_devices_count", "adjusted_vulnerability_score",
    "adjusted_vulnerability_score_level", "vulnerability_type",
]

_LAST_KNOWN_IP = re.compile(
    r"^\s*(?P<ip>\S+)\s*\(\s*Last known IP\s*\)\s*$", re.IGNORECASE,
)

# Advisory-name prefixes → derived source when xDome leaves source_name empty.
_ADVISORY_SOURCE_PREFIXES = (
    ("ELSA-", "Oracle ELSA"),
    ("RHSA-", "Red Hat"),
    ("RHBA-", "Red Hat"),
    ("ALSA-", "Amazon Linux"),
    ("USN-", "Ubuntu"),
    ("DSA-", "Debian"),
    ("GHSA-", "GitHub Advisory"),
    ("JCI-PSA-", "Johnson Controls"),
    ("ICSA-", "CISA ICS Advisory"),
    ("SSA-", "Siemens"),
    ("AB-", "Rockwell"),
)


def _claroty_headers() -> dict:
    return {
        "Authorization": f"Bearer {_env('CLAROTY_API_TOKEN')}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def _claroty_map_error(data: dict) -> dict:
    """Map 401/403 to a clear credential-rotation message."""
    if "error" not in data:
        return data
    err = str(data.get("error", ""))
    if "HTTP 401" in err or "HTTP 403" in err:
        return {
            "error": CLAROTY_CRED_HINT,
            "http_status": 401 if "401" in err else 403,
            "detail": data.get("detail"),
        }
    return data


def _claroty_post(path: str, body: dict) -> dict:
    """POST to xDome; on 401/403 reload Key Vault once and retry."""
    url = f"{_claroty_base()}{path}"
    data = _safe(_post, url, headers=_claroty_headers(), json=body)
    err = str(data.get("error", "")) if isinstance(data, dict) else ""
    if "HTTP 401" in err or "HTTP 403" in err:
        log.warning(
            "Claroty %s; reloading Key Vault secrets and retrying once", err,
        )
        _reload_secrets()
        data = _safe(_post, url, headers=_claroty_headers(), json=body)
        mapped = _claroty_map_error(data)
        if "error" in mapped:
            mapped["credential_reloaded"] = True
        return mapped
    return _claroty_map_error(data)


def _and_filter(*parts: Optional[dict]) -> Optional[dict]:
    ops = [p for p in parts if p]
    if not ops:
        return None
    if len(ops) == 1:
        return ops[0]
    return {"operation": "and", "operands": ops}


def _split_csv(value: str) -> list[str]:
    return [p.strip() for p in value.split(",") if p.strip()]


def _normalize_purdue(value: str) -> str:
    v = value.strip()
    if v.isdigit():
        return f"Level {v}"
    if v.lower().startswith("level ") and v[6:].strip().isdigit():
        return f"Level {v[6:].strip()}"
    return v


def _normalize_addrs(values) -> tuple[list[str], list[str], bool]:
    """Return (ips, last_known_ips, ip_is_stale). Drops null/empty entries."""
    ips: list[str] = []
    last_known: list[str] = []
    if not isinstance(values, list):
        values = [values] if values else []
    for raw in values:
        if raw is None:
            continue
        s = str(raw).strip()
        if not s:
            continue
        m = _LAST_KNOWN_IP.match(s)
        if m:
            last_known.append(m.group("ip"))
        else:
            ips.append(s)
    return ips, last_known, bool(last_known)


def _normalize_macs(values) -> list[str]:
    if not isinstance(values, list):
        values = [values] if values else []
    return [str(v).strip() for v in values if v is not None and str(v).strip()]


def _looks_like_cve(value: str) -> bool:
    v = (value or "").strip().upper()
    return v.startswith("CVE-") and v.count("-") >= 2


def _normalize_cve(value: str) -> str:
    return (value or "").strip().upper()


def _derive_source(v: dict) -> Optional[str]:
    """Prefer API source fields; otherwise derive from advisory name / type."""
    if v.get("source_name"):
        return v["source_name"]
    for s in v.get("sources") or []:
        if isinstance(s, dict) and s.get("name"):
            return s["name"]
    if v.get("source_url"):
        return v["source_url"]
    name = (v.get("name") or "").strip()
    upper = name.upper()
    for prefix, label in _ADVISORY_SOURCE_PREFIXES:
        if upper.startswith(prefix):
            return label
    lower = name.lower()
    if "chromium" in lower or "chrome" in lower:
        return "Chromium"
    if _looks_like_cve(name):
        return "CVE"
    return v.get("vulnerability_type") or None


def _shape_vuln(v: dict) -> dict:
    cvss = v.get("cvss_v3_score")
    adjusted_severity = v.get("adjusted_vulnerability_score_level")
    adjusted_score = v.get("adjusted_vulnerability_score")
    shaped: dict[str, Any] = {
        "id": v.get("id"),
        "name": v.get("name"),
        "cves": v.get("cve_ids") or [],
        # cvss_v3 = CVSS v3 base score. adjusted_* = xDome's own scoring —
        # they often differ (e.g. CVSS 8.8 with adjusted_severity Critical).
        "cvss_v3": cvss,
        "adjusted_severity": adjusted_severity,
        "adjusted_score": adjusted_score,
        "vector": v.get("cvss_v3_vector_string"),
        "known_exploited": v.get("is_known_exploited"),
        "vuln_type": v.get("vulnerability_type"),
        "published": v.get("published_date"),
        "affected_device_count": v.get("affected_devices_count"),
        "affected_device_count_includes_retired": AFFECTED_COUNT_INCLUDES_RETIRED,
        "description": (v.get("description") or "")[:600],
    }
    source = _derive_source(v)
    if source:
        shaped["source"] = source
    if cvss is None and adjusted_severity is None and adjusted_score is None:
        shaped["unscored"] = True
    return shaped


def _shape_device(d: dict) -> dict:
    ips, last_known, stale = _normalize_addrs(d.get("ip_list"))
    shaped: dict[str, Any] = {
        "asset_id": d.get("asset_id"),
        "uid": d.get("uid"),
        "name": d.get("device_name"),
        "type": d.get("device_type"),
        "category": d.get("device_category"),
        "manufacturer": d.get("manufacturer"),
        "model": d.get("model"),
        "os": d.get("os_name"),
        "os_version": d.get("os_version"),
        "ip": ips,
        "mac": _normalize_macs(d.get("mac_list")),
        "site": d.get("site_name"),
        "purdue": d.get("purdue_level"),
        "risk": d.get("risk_score"),
        "criticality": d.get("criticality"),
        "labels": d.get("labels") or [],
        "retired": d.get("retired"),
    }
    if last_known:
        shaped["last_known_ip"] = last_known
        shaped["ip_is_stale"] = True
    elif stale:
        shaped["ip_is_stale"] = True
    # Extra join fields when calling vulnerability-affected devices.
    # Always lists so claroty_cve_exposure can union across records.
    if d.get("vulnerability_relevance") is not None:
        rel = d.get("vulnerability_relevance")
        shaped["vulnerability_relevance"] = rel if isinstance(rel, list) else [rel]
    if d.get("vulnerability_source") is not None:
        src = d.get("vulnerability_source")
        shaped["vulnerability_source"] = src if isinstance(src, list) else [src]
    return shaped


def _merge_unique_list(existing: Optional[list], incoming) -> list:
    """Append values to a list without duplicates (order preserved)."""
    out = list(existing or [])
    values = incoming if isinstance(incoming, list) else [incoming]
    for v in values:
        if v is None or v == "":
            continue
        if v not in out:
            out.append(v)
    return out


def _list_vulns_for_cve(cve: str) -> dict:
    """Return all xDome vulnerability records whose cve_ids contain cve."""
    cve = _normalize_cve(cve)
    matches: list[dict] = []
    offset = 0
    total = None
    while True:
        data = _claroty_post("/api/v1/vulnerabilities/", {
            "limit": CLAROTY_PAGE,
            "offset": offset,
            "fields": VULN_FIELDS,
            "filter_by": {"field": "cve_ids", "operation": "in", "value": [cve]},
            "include_count": offset == 0,
        })
        if "error" in data:
            return data
        if total is None:
            total = data.get("count") or data.get("total_count")
        batch = data.get("vulnerabilities") or []
        matches.extend(batch)
        offset += len(batch)
        if not batch:
            break
        if total is not None and offset >= total:
            break
        if len(batch) < CLAROTY_PAGE:
            break
        if offset >= 500:  # safety cap
            break
    return {"cve_id": cve, "vulnerabilities": matches, "total": total or len(matches)}


def _fetch_vuln_devices(vid: str, include_retired: bool) -> dict:
    """Page through all devices for one vulnerability id."""
    devices: list[dict] = []
    offset = 0
    total = None
    while True:
        body: dict = {
            "limit": CLAROTY_PAGE,
            "offset": offset,
            "fields": DEVICE_FIELDS + [
                "vulnerability_relevance", "vulnerability_source",
                "vulnerability_last_updated",
            ],
            "include_count": offset == 0,
        }
        if not include_retired:
            body["filter_by"] = {
                "field": "retired", "operation": "equals", "value": False,
            }
        data = _claroty_post(f"/api/v1/vulnerabilities/{vid}/devices", body)
        if "error" in data:
            return data
        if total is None:
            total = data.get("count") or data.get("total_count") or 0
        batch = data.get("devices") or []
        devices.extend(batch)
        offset += len(batch)
        if not batch:
            break
        if total is not None and offset >= total:
            break
        if len(batch) < CLAROTY_PAGE:
            break
        if offset >= 20000:  # safety cap
            break
    return {"devices": devices, "total": total if total is not None else len(devices)}


def _resolve_vuln_id(vulnerability_id: str) -> dict:
    """Resolve a CVE string to a single xDome vulnerability id, or pass through."""
    raw = str(vulnerability_id).strip()
    if not raw:
        return {"error": "vulnerability_id is required (xDome id or CVE-YYYY-NNNNN)"}
    if not _looks_like_cve(raw):
        return {"id": raw}
    cve = _normalize_cve(raw)
    listed = _list_vulns_for_cve(cve)
    if "error" in listed:
        return listed
    matches = listed.get("vulnerabilities") or []
    if not matches:
        return {"error": f"no Claroty vulnerability found for {cve}"}
    if len(matches) > 1:
        return {
            "error": (
                f"multiple Claroty vulnerabilities match {cve}; "
                "use claroty_cve_exposure for a deduplicated estate-wide view, "
                "or pass one of the listed id values to claroty_vuln_devices"
            ),
            "suggest": "claroty_cve_exposure",
            "matches": [
                {
                    "id": m.get("id"),
                    "name": m.get("name"),
                    "cves": m.get("cve_ids") or [],
                    "affected_device_count": m.get("affected_devices_count"),
                    "cvss_v3": m.get("cvss_v3_score"),
                    "adjusted_severity": m.get("adjusted_vulnerability_score_level"),
                }
                for m in matches
            ],
        }
    return {"id": matches[0].get("id"), "resolved_from_cve": cve}


def _device_filter_by(
    search: str = "",
    site: str = "",
    purdue: str = "",
    category: str = "",
    risk: str = "",
    retired: Optional[bool] = None,
) -> Optional[dict]:
    parts: list[dict] = []
    if search:
        if search.count(".") == 3 and all(p.isdigit() for p in search.split(".")):
            parts.append({"field": "ip_list", "operation": "in", "value": [search]})
        else:
            parts.append({
                "field": "device_name", "operation": "contains", "value": search,
            })
    if site:
        parts.append({"field": "site_name", "operation": "contains", "value": site})
    if purdue:
        parts.append({
            "field": "purdue_level", "operation": "equals",
            "value": _normalize_purdue(purdue),
        })
    if category:
        parts.append({
            "field": "device_category", "operation": "equals",
            "value": category.strip(),
        })
    if risk:
        levels = _split_csv(risk)
        if len(levels) == 1:
            parts.append({
                "field": "risk_score", "operation": "equals", "value": levels[0],
            })
        else:
            parts.append({
                "field": "risk_score", "operation": "in", "value": levels,
            })
    if retired is not None:
        parts.append({
            "field": "retired", "operation": "equals", "value": bool(retired),
        })
    return _and_filter(*parts)


def _vuln_filter_by(
    cve_id: str = "",
    severity: str = "",
    known_exploited: Optional[bool] = None,
    published_since: str = "",
    vuln_type: str = "",
    unscored: Optional[bool] = None,
    require_affected: bool = True,
) -> Optional[dict]:
    parts: list[dict] = []
    if cve_id:
        parts.append({
            "field": "cve_ids", "operation": "in",
            "value": [_normalize_cve(cve_id)],
        })
    elif require_affected:
        parts.append({
            "field": "affected_devices_count", "operation": "greater", "value": 0,
        })
    if severity:
        levels = _split_csv(severity)
        if len(levels) == 1:
            parts.append({
                "field": "adjusted_vulnerability_score_level",
                "operation": "equals", "value": levels[0],
            })
        else:
            parts.append({
                "field": "adjusted_vulnerability_score_level",
                "operation": "in", "value": levels,
            })
    if known_exploited is not None:
        parts.append({
            "field": "is_known_exploited", "operation": "equals",
            "value": bool(known_exploited),
        })
    if published_since:
        parts.append({
            "field": "published_date", "operation": "greater",
            "value": published_since.strip(),
        })
    if vuln_type:
        parts.append({
            "field": "vulnerability_type", "operation": "equals",
            "value": vuln_type.strip(),
        })
    if unscored is True:
        # Live-verified: cvss_v3_score equals null matches unscored vendor rows.
        parts.append({
            "field": "cvss_v3_score", "operation": "equals", "value": None,
        })
    elif unscored is False:
        parts.append({
            "field": "cvss_v3_score", "operation": "greater", "value": 0,
        })
    return _and_filter(*parts)


@mcp.tool()
@versioned
def claroty_check_connectivity() -> dict:
    """Health check for the Claroty xDome connector. Returns auth status,
    API host, build stamp, and a minimal inventory probe. Call this first in
    scheduled briefs so credential/host failures fail loudly instead of
    producing an empty exposure report."""
    host = _claroty_base()
    token = _env("CLAROTY_API_TOKEN")
    out: dict[str, Any] = {
        "ok": False,
        "api_host": host,
        "token_configured": bool(token),
        "server_version": SERVER_VERSION,
    }
    if not token:
        out["error"] = "missing credentials: CLAROTY_API_TOKEN"
        return out
    data = _claroty_post("/api/v1/devices/", {
        "limit": 1,
        "offset": 0,
        "fields": ["asset_id", "device_name"],
        "include_count": True,
    })
    if "error" in data:
        out["error"] = data.get("error")
        out["http_status"] = data.get("http_status")
        out["detail"] = data.get("detail")
        if data.get("credential_reloaded"):
            out["credential_reloaded"] = True
        return out
    out["ok"] = True
    out["device_inventory_total"] = data.get("count") or data.get("total_count")
    sample = (data.get("devices") or [{}])[0]
    out["sample_asset_id"] = sample.get("asset_id")
    return out


@mcp.tool()
@versioned
def claroty_devices(
    search: str = "",
    site: str = "",
    purdue: str = "",
    category: str = "",
    risk: str = "",
    retired: Optional[bool] = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    """Query the Claroty xDome OT/IoT device inventory.

    Filters (all optional, combined with AND):
      search — IP exact match, or device_name substring
      site — site_name substring (e.g. 'San Diego')
      purdue — Purdue level ('3' or 'Level 3')
      category — device_category exact ('OT' or 'IT')
      risk — risk_score exact or comma list ('High' or 'High,Critical')
      retired — true/false; omit for both

    Returns device identity, cleaned ip/mac lists, purdue level, and risk.
    Supports pagination via offset."""
    if err := _need("CLAROTY_API_TOKEN"):
        return err
    body: dict = {
        "limit": min(limit, CLAROTY_PAGE),
        "offset": offset,
        "fields": DEVICE_FIELDS,
        "include_count": offset == 0,
    }
    filt = _device_filter_by(search, site, purdue, category, risk, retired)
    if filt:
        body["filter_by"] = filt
    data = _claroty_post("/api/v1/devices/", body)
    if "error" in data:
        return data
    return {
        "total": data.get("count") or data.get("total_count"),
        "offset": offset,
        "devices": [_shape_device(d) for d in (data.get("devices") or [])[:limit]],
    }


@mcp.tool()
@versioned
def claroty_vulnerabilities(
    cve_id: str = "",
    severity: str = "",
    known_exploited: Optional[bool] = None,
    published_since: str = "",
    vuln_type: str = "",
    unscored: Optional[bool] = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    """Query vulnerabilities Claroty xDome has matched against the OT/IoT estate.

    Filters (all optional, combined with AND):
      cve_id — normalized to uppercase server-side (lowercase is fine)
      severity — adjusted score level exact or comma list ('Critical,High')
      known_exploited — true/false (CISA KEV / Claroty exploited flag; verified
        live — e.g. CVE-2021-44228 returns true)
      published_since — ISO date lower bound (e.g. '2026-01-01')
      vuln_type — exact ('OT', 'IT', 'Platform', 'Application', 'IoT')
      unscored — true selects rows with null cvss_v3_score (vendor advisories)

    When cve_id is omitted, results are limited to vulns with
    affected_devices_count > 0. affected_device_count excludes retired assets
    (affected_device_count_includes_retired=false).

    Scoring fields: cvss_v3 is the CVSS v3 base score; adjusted_severity /
    adjusted_score are xDome's adjusted values (often differ). One CVE often
    maps to multiple records with different device counts — use
    claroty_cve_exposure for estate-wide 'seen' verdicts, not the first
    record from this list."""
    if err := _need("CLAROTY_API_TOKEN"):
        return err
    if cve_id:
        cve_id = _normalize_cve(cve_id)
    body: dict = {
        "limit": min(limit, CLAROTY_PAGE),
        "offset": offset,
        "fields": VULN_FIELDS,
        "include_count": offset == 0,
    }
    filt = _vuln_filter_by(
        cve_id=cve_id,
        severity=severity,
        known_exploited=known_exploited,
        published_since=published_since,
        vuln_type=vuln_type,
        unscored=unscored,
        require_affected=not bool(cve_id),
    )
    if filt:
        body["filter_by"] = filt
    data = _claroty_post("/api/v1/vulnerabilities/", body)
    if "error" in data:
        return data
    return {
        "total": data.get("count") or data.get("total_count"),
        "offset": offset,
        "affected_device_count_includes_retired": AFFECTED_COUNT_INCLUDES_RETIRED,
        "scoring_note": (
            "cvss_v3 is CVSS v3 base; adjusted_severity/adjusted_score are "
            "xDome adjusted values — label which you quote in briefs"
        ),
        "vulnerabilities": [
            _shape_vuln(v) for v in (data.get("vulnerabilities") or [])[:limit]
        ],
    }


@mcp.tool()
@versioned
def claroty_vuln_devices(
    vulnerability_id: str,
    include_retired: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    """Get devices affected by a single Claroty vulnerability record.

    vulnerability_id should be the opaque xDome id from claroty_vulnerabilities
    (e.g. CMOVENPM). A CVE string is accepted only when it maps to exactly one
    record; if multiple records match, the tool returns candidates and suggests
    claroty_cve_exposure (do not take the first match — the plain CVE row often
    has 0 devices while a named bundle has hundreds).

    include_retired defaults to false so the returned total matches that
    record's affected_device_count."""
    if err := _need("CLAROTY_API_TOKEN"):
        return err
    resolved = _resolve_vuln_id(vulnerability_id)
    if "error" in resolved:
        return resolved
    vid = resolved.get("id")
    if not vid:
        return {"error": f"could not resolve vulnerability_id={vulnerability_id!r}"}
    body: dict = {
        "limit": min(limit, CLAROTY_PAGE),
        "offset": offset,
        "fields": DEVICE_FIELDS + [
            "vulnerability_relevance", "vulnerability_source",
            "vulnerability_last_updated",
        ],
        "include_count": offset == 0,
    }
    if not include_retired:
        body["filter_by"] = {
            "field": "retired", "operation": "equals", "value": False,
        }
    data = _claroty_post(f"/api/v1/vulnerabilities/{vid}/devices", body)
    if "error" in data:
        return data
    out: dict[str, Any] = {
        "vulnerability_id": vid,
        "include_retired": include_retired,
        "affected_device_count_includes_retired": AFFECTED_COUNT_INCLUDES_RETIRED,
        "total": data.get("count") or data.get("total_count"),
        "offset": offset,
        "devices": [_shape_device(d) for d in (data.get("devices") or [])[:limit]],
    }
    if resolved.get("resolved_from_cve"):
        out["resolved_from_cve"] = resolved["resolved_from_cve"]
    if not include_retired:
        out["note"] = (
            "Filtered to retired=false so total aligns with "
            "vulnerabilities.affected_device_count"
        )
    return out


def _device_dedupe_key(shaped: dict) -> Optional[str]:
    """Prefer uid (stable), else asset_id."""
    if shaped.get("uid"):
        return f"uid:{shaped['uid']}"
    if shaped.get("asset_id"):
        return f"asset:{shaped['asset_id']}"
    return None


@mcp.tool()
@versioned
def claroty_cve_exposure(
    cve_id: str,
    include_retired: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    """Estate-wide exposure for a CVE across ALL matching xDome vulnerability
    records. Use this for CVE Priority Brief 'Seen in our environment' checks.

    verdict values (use these — do not treat seen=false as a clean negative):
      seen         — at least one matching device (brief: YES)
      not_seen     — xDome has record(s) for the CVE but zero matching devices
                     (brief: NO — Claroty looked)
      no_coverage  — xDome has no vulnerability record for the CVE
                     (brief: CANNOT CONFIRM — Claroty never assessed it)

    Never take the first claroty_vulnerabilities row or the record named
    exactly after the CVE (those often show 0 devices while a vendor bundle
    has hundreds). Unions devices from every matching record, deduplicated by
    uid/asset_id. Devices in multiple records list every contributing
    vulnerability id; multi-record devices are summarized and sorted first.

    cve_id is normalized to uppercase. include_retired defaults to false."""
    if err := _need("CLAROTY_API_TOKEN"):
        return err
    if not (cve_id or "").strip():
        return {"error": "cve_id is required"}
    cve = _normalize_cve(cve_id)
    if not _looks_like_cve(cve):
        return {"error": f"cve_id must look like CVE-YYYY-NNNNN, got {cve_id!r}"}

    listed = _list_vulns_for_cve(cve)
    if "error" in listed:
        return listed
    matches = listed.get("vulnerabilities") or []
    if not matches:
        return {
            "cve_id": cve,
            "verdict": "no_coverage",
            "seen": False,
            "total_unique_devices": 0,
            "record_count": 0,
            "records": [],
            "multi_record_devices": [],
            "devices": [],
            "verdict_note": (
                "No xDome vulnerability records for this CVE — Claroty has not "
                "assessed it. Priority Brief: CANNOT CONFIRM (not NO)."
            ),
        }

    by_key: dict[str, dict] = {}
    # vid -> asset_ids that were already present from an earlier record
    shared_by_record: dict[str, list[str]] = {}
    records: list[dict] = []
    for m in matches:
        vid = m.get("id")
        reported = m.get("affected_devices_count") or 0
        rec: dict[str, Any] = {
            "id": vid,
            "name": m.get("name"),
            "vuln_type": m.get("vulnerability_type"),
            "affected_device_count": reported,
            "cvss_v3": m.get("cvss_v3_score"),
            "adjusted_severity": m.get("adjusted_vulnerability_score_level"),
            "adjusted_score": m.get("adjusted_vulnerability_score"),
            "known_exploited": m.get("is_known_exploited"),
            "devices_contributed": 0,
            "devices_already_counted": 0,
            "shared_asset_ids": [],
        }
        source = _derive_source(m)
        if source:
            rec["source"] = source
        if not vid:
            records.append(rec)
            continue
        fetched = _fetch_vuln_devices(str(vid), include_retired=include_retired)
        if "error" in fetched:
            rec["error"] = fetched.get("error")
            records.append(rec)
            continue
        raw_devices = fetched.get("devices") or []
        rec["devices_fetched"] = fetched.get("total") or len(raw_devices)
        contributed = 0
        already = 0
        shared_assets: list[str] = []
        for d in raw_devices:
            shaped = _shape_device(d)
            key = _device_dedupe_key(shaped)
            if not key:
                continue
            asset_label = shaped.get("asset_id") or shaped.get("uid")
            if key not in by_key:
                shaped["contributing_vulnerability_ids"] = [vid]
                # Normalize join attrs to lists for multi-record union.
                if "vulnerability_source" in shaped:
                    shaped["vulnerability_source"] = list(shaped["vulnerability_source"])
                if "vulnerability_relevance" in shaped:
                    shaped["vulnerability_relevance"] = list(
                        shaped["vulnerability_relevance"],
                    )
                by_key[key] = shaped
                contributed += 1
            else:
                existing = by_key[key]
                ids = existing.setdefault("contributing_vulnerability_ids", [])
                if vid not in ids:
                    ids.append(vid)
                if shaped.get("vulnerability_source"):
                    existing["vulnerability_source"] = _merge_unique_list(
                        existing.get("vulnerability_source"),
                        shaped["vulnerability_source"],
                    )
                if shaped.get("vulnerability_relevance"):
                    existing["vulnerability_relevance"] = _merge_unique_list(
                        existing.get("vulnerability_relevance"),
                        shaped["vulnerability_relevance"],
                    )
                already += 1
                if asset_label and asset_label not in shared_assets:
                    shared_assets.append(str(asset_label))
        rec["devices_contributed"] = contributed
        rec["devices_already_counted"] = already
        rec["shared_asset_ids"] = shared_assets
        if already and not contributed:
            rec["note"] = (
                "All fetched devices were already counted under an earlier "
                "record; see shared_asset_ids and those devices' "
                "contributing_vulnerability_ids for full attribution"
            )
        records.append(rec)
        shared_by_record[str(vid)] = shared_assets

    unique = list(by_key.values())
    # Multi-record devices first so attribution is visible without paging.
    unique.sort(key=lambda d: (
        0 if len(d.get("contributing_vulnerability_ids") or []) > 1 else 1,
        d.get("name") or "",
        d.get("asset_id") or "",
    ))
    multi = [
        {
            "asset_id": d.get("asset_id"),
            "uid": d.get("uid"),
            "name": d.get("name"),
            "contributing_vulnerability_ids": d.get("contributing_vulnerability_ids"),
            "vulnerability_source": d.get("vulnerability_source"),
            "vulnerability_relevance": d.get("vulnerability_relevance"),
        }
        for d in unique
        if len(d.get("contributing_vulnerability_ids") or []) > 1
    ]

    page_limit = min(max(limit, 0), CLAROTY_PAGE)
    page_offset = max(offset, 0)
    seen = len(unique) > 0
    verdict = "seen" if seen else "not_seen"
    verdict_note = (
        "Matching devices found in inventory (Priority Brief: YES)."
        if seen else
        "xDome has vulnerability record(s) for this CVE but no matching "
        "devices after dedupe (Priority Brief: NO — Claroty looked)."
    )
    return {
        "cve_id": cve,
        "verdict": verdict,
        "seen": seen,
        "total_unique_devices": len(unique),
        "include_retired": include_retired,
        "affected_device_count_includes_retired": AFFECTED_COUNT_INCLUDES_RETIRED,
        "record_count": len(matches),
        "records": records,
        "multi_record_device_count": len(multi),
        "multi_record_devices": multi[:50],
        "offset": page_offset,
        "devices": unique[page_offset:page_offset + page_limit],
        "verdict_note": verdict_note,
        "scoring_note": (
            "cvss_v3 is CVSS v3 base; adjusted_severity/adjusted_score are "
            "xDome adjusted values — label which you quote in briefs"
        ),
        "note": (
            "total_unique_devices is deduplicated by uid/asset_id across "
            "records; do not sum records[].affected_device_count. "
            "devices_contributed is new uniques only; devices_already_counted "
            "were attributed to earlier records but still list this id on "
            "the device via contributing_vulnerability_ids."
        ),
    }


if __name__ == "__main__":
    mcp.run()

