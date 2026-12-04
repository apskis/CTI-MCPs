"""Hybrid Analysis (Falcon Sandbox) MCP server — hash/IOC search, overview, submit.

Uses Hybrid Analysis API v2.
Docs: https://hybrid-analysis.com/docs/api/v2
Base: https://hybrid-analysis.com/api/v2
Auth: api-key header. User-Agent must be \"Falcon Sandbox\".
"""

import os

# Keep FastMCP's startup banner off stdout/stderr noise in Claude Desktop.
os.environ.setdefault("FASTMCP_SHOW_SERVER_BANNER", "false")

from typing import Any, Optional
from urllib.parse import quote

import httpx
from fastmcp import FastMCP
from _shared import TIMEOUT, _env, _need, MAX_ITEMS, versioned

mcp = FastMCP("hybrid-analysis")

_DEFAULT_API = "https://hybrid-analysis.com/api/v2"
# API rejects requests without this exact User-Agent.
_USER_AGENT = "Falcon Sandbox"
# Windows 10 64-bit — common default; list others via hybridanalysis_environments.
_DEFAULT_ENV_ID = 160

_VERDICT_LABELS = {
    1: "whitelisted",
    2: "no_verdict",
    3: "no_specific_threat",
    4: "suspicious",
    5: "malicious",
}


def _api_base() -> str:
    return (_env("HYBRID_ANALYSIS_API_URL") or _DEFAULT_API).rstrip("/")


def _headers() -> dict:
    return {
        "api-key": _env("HYBRID_ANALYSIS_API_KEY") or "",
        "User-Agent": _USER_AGENT,
        "Accept": "application/json",
    }


def _ha_request(
    method: str,
    path: str,
    *,
    params: Optional[dict] = None,
    data: Optional[dict] = None,
    timeout: httpx.Timeout = TIMEOUT,
) -> Any:
    url = f"{_api_base()}{path}"
    with httpx.Client(timeout=timeout, follow_redirects=True) as c:
        r = c.request(
            method,
            url,
            headers=_headers(),
            params=params,
            data=data,
        )
        try:
            body = r.json() if r.content else None
        except ValueError:
            if not r.is_success:
                return {
                    "error": f"HTTP {r.status_code}",
                    "detail": r.text[:500],
                }
            return {"error": "unexpected non-JSON response", "status": r.status_code}

        if r.is_success:
            return body

        detail = None
        if isinstance(body, dict):
            detail = body.get("message") or body.get("error") or body.get("detail")
            if not detail and isinstance(body.get("errors"), list) and body["errors"]:
                err0 = body["errors"][0]
                detail = err0.get("message") if isinstance(err0, dict) else str(err0)
        return {
            "error": f"HTTP {r.status_code}",
            "detail": (detail or (r.text[:500] if r.text else "request failed")),
        }


def _safe_ha(method: str, path: str, **kwargs) -> Any:
    try:
        return _ha_request(method, path, **kwargs)
    except httpx.HTTPError as e:
        return {"error": "request failed", "detail": str(e)[:300]}


def _sample_url(sha256: Optional[str], job_id: Optional[str] = None) -> Optional[str]:
    if not sha256:
        return None
    if job_id:
        return f"https://hybrid-analysis.com/sample/{sha256}/{job_id}"
    return f"https://hybrid-analysis.com/sample/{sha256}"


def _shape_hash_report(item: dict) -> dict:
    return {
        "id": item.get("id") or item.get("job_id"),
        "environment_id": item.get("environment_id"),
        "environment_description": item.get("environment_description"),
        "state": item.get("state"),
        "verdict": item.get("verdict"),
        "error_type": item.get("error_type"),
        "error_origin": item.get("error_origin"),
    }


def _shape_term_hit(item: dict) -> dict:
    job_id = item.get("job_id")
    sha256 = item.get("sha256")
    return {
        "sha256": sha256,
        "job_id": job_id,
        "verdict": item.get("verdict"),
        "threat_score": item.get("threat_score"),
        "av_detect": item.get("av_detect"),
        "vx_family": item.get("vx_family"),
        "submit_name": item.get("submit_name"),
        "type": item.get("type"),
        "size": item.get("size"),
        "environment_id": item.get("environment_id"),
        "environment_description": item.get("environment_description"),
        "analysis_start_time": item.get("analysis_start_time"),
        "sample_url": _sample_url(sha256, job_id),
    }


def _shape_overview(data: dict) -> dict:
    reports = data.get("reports") or []
    scanners = data.get("scanners_v2") or data.get("scanners") or {}
    scanner_names = list(scanners.keys())[:20] if isinstance(scanners, dict) else []
    return {
        "sha256": data.get("sha256"),
        "last_file_name": data.get("last_file_name"),
        "other_file_name": (data.get("other_file_name") or [])[:15],
        "threat_score": data.get("threat_score"),
        "verdict": data.get("verdict"),
        "url_analysis": data.get("url_analysis"),
        "size": data.get("size"),
        "type": data.get("type"),
        "tags": (data.get("tags") or [])[:25],
        "vx_family": data.get("vx_family"),
        "multiscan_result": data.get("multiscan_result"),
        "related_parent_hashes": (data.get("related_parent_hashes") or [])[:10],
        "related_children_hashes": (data.get("related_children_hashes") or [])[:10],
        "reports": reports[:MAX_ITEMS] if isinstance(reports, list) else reports,
        "community_score_votes_up": data.get("community_score_votes_up"),
        "community_score_votes_down": data.get("community_score_votes_down"),
        "scanner_names": scanner_names,
        "sample_url": _sample_url(data.get("sha256")),
    }


def _shape_summary(data: dict) -> dict:
    job_id = data.get("job_id")
    sha256 = data.get("sha256")
    certs = []
    for c in (data.get("certificates") or [])[:8]:
        if isinstance(c, dict):
            certs.append({
                "owner": c.get("owner"),
                "issuer": c.get("issuer"),
                "valid_from": c.get("valid_from") or c.get("valid_from_time"),
                "valid_to": c.get("valid_to") or c.get("valid_to_time"),
            })
    return {
        "job_id": job_id,
        "sha256": sha256,
        "md5": data.get("md5"),
        "sha1": data.get("sha1"),
        "ssdeep": data.get("ssdeep"),
        "imphash": data.get("imphash"),
        "submit_name": data.get("submit_name"),
        "type": data.get("type"),
        "size": data.get("size"),
        "target_url": data.get("target_url"),
        "state": data.get("state"),
        "environment_id": data.get("environment_id"),
        "environment_description": data.get("environment_description"),
        "verdict": data.get("verdict"),
        "threat_score": data.get("threat_score"),
        "av_detect": data.get("av_detect"),
        "vx_family": data.get("vx_family"),
        "analysis_start_time": data.get("analysis_start_time"),
        "certificates": certs,
        "sample_url": _sample_url(sha256, job_id),
        "domains": (data.get("domains") or [])[:30],
        "hosts": (data.get("hosts") or [])[:30],
        "mitre_attcks": (data.get("mitre_attcks") or data.get("mitre_attacks") or [])[:20],
    }


def _parse_verdict(verdict: Optional[str]) -> Optional[int]:
    if verdict is None or str(verdict).strip() == "":
        return None
    raw = str(verdict).strip().lower().replace(" ", "_")
    if raw.isdigit():
        n = int(raw)
        return n if n in _VERDICT_LABELS else None
    for num, label in _VERDICT_LABELS.items():
        if raw == label or raw == label.replace("_", " "):
            return num
    aliases = {
        "clean": 3,
        "benign": 3,
        "suspicious": 4,
        "malicious": 5,
        "malware": 5,
        "whitelisted": 1,
        "no_verdict": 2,
        "unknown": 2,
    }
    return aliases.get(raw)


@mcp.tool()
@versioned
def hybridanalysis_search_hash(file_hash: str) -> dict:
    """Search Hybrid Analysis by file hash (MD5, SHA1, SHA256, or SHA512).

    Prefer this before submitting a new analysis. Returns matching SHA256s and
    related sandbox report IDs with verdicts. Passive — does not contact the target.
    """
    if err := _need("HYBRID_ANALYSIS_API_KEY"):
        return err
    h = (file_hash or "").strip().lower()
    if not h or any(c not in "0123456789abcdef" for c in h):
        return {"error": "file_hash must be a hex MD5/SHA1/SHA256/SHA512 digest"}
    if len(h) not in (32, 40, 64, 128):
        return {"error": "file_hash length must be 32, 40, 64, or 128 hex chars"}

    data = _safe_ha("GET", "/search/hash", params={"hash": h})
    if isinstance(data, dict) and data.get("error"):
        return data

    # New GET response: {sha256s, reports}; older clients sometimes got a list.
    if isinstance(data, list):
        reports = [_shape_hash_report(x) for x in data[:MAX_ITEMS] if isinstance(x, dict)]
        return {"hash": h, "returned": len(reports), "reports": reports}

    if not isinstance(data, dict):
        return {"error": "unexpected response", "detail": str(data)[:300]}

    reports = [
        _shape_hash_report(x)
        for x in (data.get("reports") or [])[:MAX_ITEMS]
        if isinstance(x, dict)
    ]
    return {
        "hash": h,
        "sha256s": data.get("sha256s") or [],
        "returned": len(reports),
        "reports": reports,
        "hint": "Use hybridanalysis_overview(sha256) or hybridanalysis_report_summary(job_id).",
    }


@mcp.tool()
@versioned
def hybridanalysis_search_terms(
    domain: Optional[str] = None,
    host: Optional[str] = None,
    filename: Optional[str] = None,
    url: Optional[str] = None,
    vx_family: Optional[str] = None,
    tag: Optional[str] = None,
    verdict: Optional[str] = None,
    ssdeep: Optional[str] = None,
    similar_to: Optional[str] = None,
) -> dict:
    """Search Hybrid Analysis reports by IOC terms (domain, host, filename, etc.).

    At least one term is required. verdict accepts malicious/suspicious/clean or
    numeric 1–5 (1 whitelisted … 5 malicious). Passive search — prefer before submit.
    """
    if err := _need("HYBRID_ANALYSIS_API_KEY"):
        return err

    form: dict[str, Any] = {}
    if domain:
        form["domain"] = domain.strip()
    if host:
        form["host"] = host.strip()
    if filename:
        form["filename"] = filename.strip()
    if url:
        form["url"] = url.strip()
    if vx_family:
        form["vx_family"] = vx_family.strip()
    if tag:
        form["tag"] = tag.strip()
    if ssdeep:
        form["ssdeep"] = ssdeep.strip()
    if similar_to:
        form["similar_to"] = similar_to.strip().lower()
    if verdict is not None and str(verdict).strip() != "":
        parsed = _parse_verdict(verdict)
        if parsed is None:
            return {
                "error": "verdict must be malicious/suspicious/clean/whitelisted "
                "or integer 1-5",
            }
        form["verdict"] = parsed

    if not form:
        return {"error": "provide at least one search term"}

    data = _safe_ha("POST", "/search/terms", data=form)
    if isinstance(data, dict) and data.get("error"):
        return data

    # Response is typically a list of {search_terms, count, result}.
    blocks = data if isinstance(data, list) else [data]
    results = []
    total = 0
    for block in blocks:
        if not isinstance(block, dict):
            continue
        total += int(block.get("count") or 0)
        for hit in (block.get("result") or [])[:MAX_ITEMS]:
            if isinstance(hit, dict):
                results.append(_shape_term_hit(hit))
        if len(results) >= MAX_ITEMS:
            results = results[:MAX_ITEMS]
            break

    return {
        "terms": form,
        "count": total,
        "returned": len(results),
        "results": results,
    }


@mcp.tool()
@versioned
def hybridanalysis_overview(sha256: str) -> dict:
    """Get the aggregated Hybrid Analysis overview for a SHA256.

    Includes verdict, threat score, family, tags, related hashes, and report IDs.
    Prefer after hybridanalysis_search_hash. Passive.
    """
    if err := _need("HYBRID_ANALYSIS_API_KEY"):
        return err
    digest = (sha256 or "").strip().lower()
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        return {"error": "sha256 must be a 64-character hex digest"}

    data = _safe_ha("GET", f"/overview/{digest}")
    if isinstance(data, dict) and data.get("error"):
        return data
    if not isinstance(data, dict):
        return {"error": "unexpected response", "detail": str(data)[:300]}
    return _shape_overview(data)


@mcp.tool()
@versioned
def hybridanalysis_report_summary(report_id: str) -> dict:
    """Get a sandbox report summary by job ID (or sha256:environmentId).

    Returns hashes, verdict, threat score, family, and environment. Container
    files may return HTTP 410. Passive.
    """
    if err := _need("HYBRID_ANALYSIS_API_KEY"):
        return err
    rid = (report_id or "").strip()
    if not rid:
        return {"error": "report_id is required"}

    data = _safe_ha("GET", f"/report/{quote(rid, safe='')}/summary")
    if isinstance(data, dict) and data.get("error"):
        return data
    if not isinstance(data, dict):
        return {"error": "unexpected response", "detail": str(data)[:300]}
    return _shape_summary(data)


@mcp.tool()
@versioned
def hybridanalysis_report_state(report_id: str) -> dict:
    """Poll Hybrid Analysis submission state by job ID.

    Use after hybridanalysis_submit_url. States include SUCCESS, ERROR, IN_QUEUE,
    IN_PROGRESS. Passive.
    """
    if err := _need("HYBRID_ANALYSIS_API_KEY"):
        return err
    rid = (report_id or "").strip()
    if not rid:
        return {"error": "report_id is required"}

    data = _safe_ha("GET", f"/report/{quote(rid, safe='')}/state")
    if isinstance(data, dict) and data.get("error"):
        return data
    if not isinstance(data, dict):
        return {"error": "unexpected response", "detail": str(data)[:300]}

    related = []
    for r in (data.get("related_reports") or [])[:20]:
        if isinstance(r, dict):
            related.append({
                "job_id": r.get("job_id"),
                "sha256": r.get("sha256"),
                "state": r.get("state"),
                "verdict": r.get("verdict"),
            })
    return {
        "report_id": rid,
        "state": data.get("state"),
        "error_type": data.get("error_type"),
        "error_origin": data.get("error_origin"),
        "error": data.get("error"),
        "related_reports": related,
        "hint": (
            "When state is SUCCESS, call hybridanalysis_report_summary "
            "with this report_id."
        ),
    }


@mcp.tool()
@versioned
def hybridanalysis_submit_url(
    url: str,
    environment_id: int = _DEFAULT_ENV_ID,
    network_settings: str = "default",
    comment: Optional[str] = None,
) -> dict:
    """Submit a URL for full Falcon Sandbox analysis on Hybrid Analysis.

    environment_id defaults to 160 (Windows 10 64-bit). Use
    hybridanalysis_environments for other IDs. network_settings: default, tor,
    or simulated. Active — the sandbox contacts the URL. Prefer search first.
    Returns job_id — poll with hybridanalysis_report_state.
    """
    if err := _need("HYBRID_ANALYSIS_API_KEY"):
        return err
    target = (url or "").strip()
    if not target:
        return {"error": "url is required"}

    net = (network_settings or "default").strip().lower()
    if net not in ("default", "tor", "simulated"):
        return {"error": "network_settings must be default, tor, or simulated"}

    form: dict[str, Any] = {
        "url": target,
        "environment_id": int(environment_id),
        "network_settings": net,
    }
    if comment:
        form["comment"] = comment.strip()

    data = _safe_ha(
        "POST",
        "/submit/url",
        data=form,
        timeout=httpx.Timeout(60.0, connect=15.0),
    )
    if isinstance(data, dict) and data.get("error"):
        return data
    if not isinstance(data, dict):
        return {"error": "unexpected response", "detail": str(data)[:300]}

    job_id = data.get("job_id")
    sha256 = data.get("sha256")
    return {
        "job_id": job_id,
        "submission_id": data.get("submission_id"),
        "environment_id": data.get("environment_id"),
        "sha256": sha256,
        "sample_url": _sample_url(sha256, job_id),
        "hint": "Poll hybridanalysis_report_state with job_id, then report_summary.",
    }


@mcp.tool()
@versioned
def hybridanalysis_submit_url_to_file(
    url: str,
    environment_id: int = _DEFAULT_ENV_ID,
    network_settings: str = "default",
    comment: Optional[str] = None,
) -> dict:
    """Download a file from a URL and analyze it in the sandbox.

    Use for direct file links (url-to-file), not website browsing
    (use hybridanalysis_submit_url for that). Active — fetches the URL.
    """
    if err := _need("HYBRID_ANALYSIS_API_KEY"):
        return err
    target = (url or "").strip()
    if not target:
        return {"error": "url is required"}

    net = (network_settings or "default").strip().lower()
    if net not in ("default", "tor", "simulated"):
        return {"error": "network_settings must be default, tor, or simulated"}

    form: dict[str, Any] = {
        "url": target,
        "environment_id": int(environment_id),
        "network_settings": net,
    }
    if comment:
        form["comment"] = comment.strip()

    data = _safe_ha(
        "POST",
        "/submit/url-to-file",
        data=form,
        timeout=httpx.Timeout(90.0, connect=15.0),
    )
    if isinstance(data, dict) and data.get("error"):
        return data
    if not isinstance(data, dict):
        return {"error": "unexpected response", "detail": str(data)[:300]}

    job_id = data.get("job_id")
    sha256 = data.get("sha256")
    return {
        "job_id": job_id,
        "submission_id": data.get("submission_id"),
        "environment_id": data.get("environment_id"),
        "sha256": sha256,
        "sample_url": _sample_url(sha256, job_id),
        "hint": "Poll hybridanalysis_report_state with job_id, then report_summary.",
    }


@mcp.tool()
@versioned
def hybridanalysis_environments() -> dict:
    """List Hybrid Analysis sandbox environments (id + description)."""
    if err := _need("HYBRID_ANALYSIS_API_KEY"):
        return err
    data = _safe_ha("GET", "/system/environments")
    if isinstance(data, dict) and data.get("error"):
        return data
    envs = data if isinstance(data, list) else data
    shaped = []
    if isinstance(envs, list):
        for e in envs[:50]:
            if isinstance(e, dict):
                shaped.append({
                    "id": e.get("id") or e.get("environment_id"),
                    "description": e.get("description") or e.get("name"),
                    "architecture": e.get("architecture"),
                    "os": e.get("os") or e.get("os_version"),
                    "virtual": e.get("virtual"),
                })
    return {
        "environments": shaped or envs,
        "default_environment_id": _DEFAULT_ENV_ID,
    }


@mcp.tool()
@versioned
def hybridanalysis_key_info() -> dict:
    """Show Hybrid Analysis API key auth level and user (key value redacted)."""
    if err := _need("HYBRID_ANALYSIS_API_KEY"):
        return err
    data = _safe_ha("GET", "/key/current")
    if isinstance(data, dict) and data.get("error"):
        return data
    if not isinstance(data, dict):
        return {"error": "unexpected response", "detail": str(data)[:300]}

    user = data.get("user") if isinstance(data.get("user"), dict) else {}
    return {
        "auth_level": data.get("auth_level"),
        "auth_level_name": data.get("auth_level_name"),
        "user_name": user.get("name") if user else None,
        "api_key": "[redacted]",
    }


if __name__ == "__main__":
    mcp.run()
