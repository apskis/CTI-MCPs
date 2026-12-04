"""Joe Sandbox Cloud MCP server — malware/URL analysis search, submit, reports.

Uses Joe Sandbox Cloud REST API v2 (form-encoded POST, apikey field).
Docs / client reference: https://github.com/joesecurity/jbxapi
Cloud base: https://www.joesandbox.com/api
"""

import json
from typing import Any, Optional

import httpx
from fastmcp import FastMCP
from _shared import TIMEOUT, _env, _need, MAX_ITEMS, versioned, log

mcp = FastMCP("joesandbox")

# Current Cloud endpoint (legacy keys used jbxcloud.joesecurity.org).
_DEFAULT_API = "https://www.joesandbox.com/api"
_USER_AGENT = "CTI-MCPs-joesandbox/1.0"
_REPORT_TYPES = frozenset({
    "jsonfixed", "json", "lightjsonfixed", "lightjson",
    "iocjson", "xml", "html", "pdf",
})
# Full JSON reports can be huge; keep enough signal for triage.
_MAX_REPORT_CHARS = 120_000


def _api_base() -> str:
    return (_env("JOESANDBOX_API_URL") or _DEFAULT_API).rstrip("/")


def _auth_data(**extra: Any) -> dict:
    data = {"apikey": _env("JOESANDBOX_API_KEY") or ""}
    data.update({k: v for k, v in extra.items() if v is not None})
    return data


def _joe_post(path: str, data: dict, *, timeout: httpx.Timeout = TIMEOUT) -> Any:
    """POST form data; unwrap the API's {"data": ...} envelope on success."""
    url = f"{_api_base()}{path}"
    with httpx.Client(timeout=timeout, follow_redirects=True) as c:
        r = c.post(
            url,
            data=data,
            headers={"User-Agent": _USER_AGENT, "Accept": "application/json"},
        )
        try:
            body = r.json()
        except ValueError:
            r.raise_for_status()
            return {"error": "unexpected non-JSON response", "status": r.status_code}

        if r.is_success:
            if isinstance(body, dict) and "data" in body:
                return body["data"]
            return body

        err = None
        if isinstance(body, dict):
            errors = body.get("errors") or []
            if errors and isinstance(errors[0], dict):
                err = errors[0].get("message") or errors[0].get("code")
            err = err or body.get("error") or body.get("message")
        return {
            "error": f"HTTP {r.status_code}",
            "detail": (err or r.text)[:500],
        }


def _safe_joe(path: str, data: dict, **kwargs) -> Any:
    try:
        return _joe_post(path, data, **kwargs)
    except httpx.HTTPError as e:
        return {"error": "request failed", "detail": str(e)[:300]}


def _shape_analysis(item: dict) -> dict:
    runs_out = []
    for run in (item.get("runs") or [])[:12]:
        if not isinstance(run, dict):
            continue
        runs_out.append({
            "system": run.get("system"),
            "detection": run.get("detection"),
            "score": run.get("score"),
            "yara": run.get("yara"),
            "sigma": run.get("sigma"),
            "snort": run.get("snort"),
            "error": run.get("error"),
        })
    return {
        "webid": item.get("webid"),
        "status": item.get("status"),
        "detection": item.get("detection"),
        "score": item.get("score"),
        "threatname": item.get("threatname"),
        "classification": item.get("classification"),
        "filename": item.get("filename"),
        "md5": item.get("md5"),
        "sha1": item.get("sha1"),
        "sha256": item.get("sha256"),
        "time": item.get("time"),
        "duration": item.get("duration"),
        "comments": item.get("comments"),
        "tags": item.get("tags") or [],
        "scriptname": item.get("scriptname"),
        "encrypted": item.get("encrypted"),
        "runs": runs_out,
        "report_url": (
            f"https://www.joesandbox.com/analysis/{item.get('webid')}/0/html"
            if item.get("webid") else None
        ),
    }


def _shape_submission(data: dict) -> dict:
    analyses = []
    for a in (data.get("analyses") or [])[:MAX_ITEMS]:
        if isinstance(a, dict):
            analyses.append(_shape_analysis(a))
    most = data.get("most_relevant_analysis") or {}
    return {
        "submission_id": data.get("submission_id"),
        "status": data.get("status"),
        "name": data.get("name") or data.get("filename"),
        "time": data.get("time"),
        "most_relevant_analysis": {
            "webid": most.get("webid"),
            "detection": most.get("detection"),
            "score": most.get("score"),
        } if most else None,
        "analyses": analyses,
        "analyses_returned": len(analyses),
    }


@mcp.tool()
@versioned
def joesandbox_search(query: str) -> dict:
    """Search Joe Sandbox analyses by hash, filename, URL, comment, or webid.

    Prefer search before submitting a new analysis. Query matches MD5, SHA1,
    SHA256, filename, cookbook name, comment, URL, and report id.
    """
    if err := _need("JOESANDBOX_API_KEY"):
        return err
    q = (query or "").strip()
    if not q:
        return {"error": "query is required"}

    data = _safe_joe("/v2/analysis/search", _auth_data(q=q))
    if isinstance(data, dict) and data.get("error"):
        return data

    items = data if isinstance(data, list) else []
    results = [_shape_analysis(x) for x in items[:MAX_ITEMS] if isinstance(x, dict)]
    return {
        "query": q,
        "returned": len(results),
        "results": results,
    }


@mcp.tool()
@versioned
def joesandbox_analysis_info(webid: str) -> dict:
    """Get status and key attributes for a Joe Sandbox analysis by webid.

    Status is typically submitted, running, or finished. Detection values:
    unknown, clean, suspicious, malicious. Use after search or submit.
    """
    if err := _need("JOESANDBOX_API_KEY"):
        return err
    wid = (webid or "").strip()
    if not wid:
        return {"error": "webid is required"}

    data = _safe_joe("/v2/analysis/info", _auth_data(webid=wid))
    if isinstance(data, dict) and data.get("error"):
        return data
    if not isinstance(data, dict):
        return {"error": "unexpected response", "detail": str(data)[:300]}
    return _shape_analysis(data)


@mcp.tool()
@versioned
def joesandbox_report(webid: str, report_type: str = "jsonfixed") -> dict:
    """Download a finished analysis report (JSON by default).

    report_type: jsonfixed (recommended), json, lightjsonfixed, lightjson,
    iocjson. Large reports are truncated for MCP; open report_url for the
    full HTML UI. Analysis must be finished.
    """
    if err := _need("JOESANDBOX_API_KEY"):
        return err
    wid = (webid or "").strip()
    if not wid:
        return {"error": "webid is required"}

    rtype = (report_type or "jsonfixed").strip().lower()
    if rtype not in _REPORT_TYPES:
        return {
            "error": f"unsupported report_type: {rtype}",
            "allowed": sorted(_REPORT_TYPES),
        }

    url = f"{_api_base()}/v2/analysis/download"
    try:
        with httpx.Client(timeout=httpx.Timeout(90.0, connect=15.0), follow_redirects=True) as c:
            r = c.post(
                url,
                data=_auth_data(webid=wid, type=rtype),
                headers={"User-Agent": _USER_AGENT, "Accept": "*/*"},
            )
            if not r.is_success:
                try:
                    body = r.json()
                    errors = (body.get("errors") or [{}])[0]
                    detail = errors.get("message") or r.text[:500]
                except Exception:
                    detail = r.text[:500]
                return {"error": f"HTTP {r.status_code}", "detail": detail, "webid": wid}

            ctype = (r.headers.get("content-type") or "").lower()
            if "json" in ctype or rtype.endswith("json") or "json" in rtype:
                try:
                    report = r.json()
                except ValueError:
                    text = r.text
                    truncated = len(text) > _MAX_REPORT_CHARS
                    return {
                        "webid": wid,
                        "report_type": rtype,
                        "truncated": truncated,
                        "text": text[:_MAX_REPORT_CHARS],
                    }
                # Compact large nested reports into a string budget for MCP.
                raw = json.dumps(report, default=str)
                truncated = len(raw) > _MAX_REPORT_CHARS
                if truncated:
                    return {
                        "webid": wid,
                        "report_type": rtype,
                        "truncated": True,
                        "bytes": len(raw),
                        "hint": "Report too large for MCP; use joesandbox_analysis_info or open report_url.",
                        "report_url": f"https://www.joesandbox.com/analysis/{wid}/0/html",
                        "preview": raw[:_MAX_REPORT_CHARS],
                    }
                return {
                    "webid": wid,
                    "report_type": rtype,
                    "truncated": False,
                    "report": report,
                    "report_url": f"https://www.joesandbox.com/analysis/{wid}/0/html",
                }

            text = r.text
            truncated = len(text) > _MAX_REPORT_CHARS
            return {
                "webid": wid,
                "report_type": rtype,
                "content_type": r.headers.get("content-type"),
                "truncated": truncated,
                "text": text[:_MAX_REPORT_CHARS],
                "report_url": f"https://www.joesandbox.com/analysis/{wid}/0/html",
            }
    except httpx.HTTPError as e:
        return {"error": "request failed", "detail": str(e)[:300], "webid": wid}


@mcp.tool()
@versioned
def joesandbox_submit_url(
    url: str,
    systems: Optional[str] = None,
    comments: Optional[str] = None,
    tags: Optional[str] = None,
) -> dict:
    """Submit a website URL for live browser/sandbox analysis.

    systems is a comma-separated list of analyzer names from joesandbox_systems
    (omit for automatic selection). Returns submission_id — poll with
    joesandbox_submission_info until analyses have webids, then
    joesandbox_analysis_info / joesandbox_report.
    Search first when a recent analysis may already exist.
    """
    if err := _need("JOESANDBOX_API_KEY"):
        return err
    target = (url or "").strip()
    if not target:
        return {"error": "url is required"}

    data = _auth_data(url=target, comments=(comments or "").strip() or None)
    data["accept-tac"] = "1"
    if systems:
        data["systems[]"] = [s.strip() for s in systems.split(",") if s.strip()]
    if tags:
        data["tags[]"] = [t.strip() for t in tags.split(",") if t.strip()][:10]

    result = _safe_joe("/v2/submission/new", data, timeout=httpx.Timeout(60.0, connect=15.0))
    if isinstance(result, dict) and result.get("error"):
        return result

    submission_id = result.get("submission_id") if isinstance(result, dict) else None
    return {
        "submission_id": submission_id,
        "url": target,
        "raw": result if isinstance(result, dict) else {"data": result},
        "hint": (
            "Call joesandbox_submission_info with this submission_id. "
            "When analyses appear, use their webid with joesandbox_analysis_info."
        ),
    }


@mcp.tool()
@versioned
def joesandbox_submit_sample_url(
    sample_url: str,
    systems: Optional[str] = None,
    comments: Optional[str] = None,
    tags: Optional[str] = None,
    archive_password: Optional[str] = None,
) -> dict:
    """Submit a file hosted at a URL — Joe Sandbox downloads and analyzes it.

    Use for direct file links (sample-url), not website browsing (use
    joesandbox_submit_url for that). archive_password defaults to the sandbox
    default (infected) when omitted.
    """
    if err := _need("JOESANDBOX_API_KEY"):
        return err
    target = (sample_url or "").strip()
    if not target:
        return {"error": "sample_url is required"}

    data = _auth_data(comments=(comments or "").strip() or None)
    data["sample-url"] = target
    data["accept-tac"] = "1"
    if systems:
        data["systems[]"] = [s.strip() for s in systems.split(",") if s.strip()]
    if tags:
        data["tags[]"] = [t.strip() for t in tags.split(",") if t.strip()][:10]
    if archive_password:
        data["archive-password"] = archive_password

    result = _safe_joe("/v2/submission/new", data, timeout=httpx.Timeout(60.0, connect=15.0))
    if isinstance(result, dict) and result.get("error"):
        return result

    submission_id = result.get("submission_id") if isinstance(result, dict) else None
    return {
        "submission_id": submission_id,
        "sample_url": target,
        "raw": result if isinstance(result, dict) else {"data": result},
        "hint": (
            "Call joesandbox_submission_info with this submission_id, then "
            "joesandbox_analysis_info / joesandbox_report with the webid."
        ),
    }


@mcp.tool()
@versioned
def joesandbox_submission_info(submission_id: str) -> dict:
    """Get submission status and linked analysis webids.

    Use after joesandbox_submit_url / joesandbox_submit_sample_url. When
    analyses finish, call joesandbox_analysis_info or joesandbox_report.
    """
    if err := _need("JOESANDBOX_API_KEY"):
        return err
    sid = (submission_id or "").strip()
    if not sid:
        return {"error": "submission_id is required"}

    data = _safe_joe("/v2/submission/info", _auth_data(submission_id=sid))
    if isinstance(data, dict) and data.get("error"):
        return data
    if not isinstance(data, dict):
        return {"error": "unexpected response", "detail": str(data)[:300]}
    return _shape_submission(data)


@mcp.tool()
@versioned
def joesandbox_systems() -> dict:
    """List available Joe Sandbox analyzer systems for submissions."""
    if err := _need("JOESANDBOX_API_KEY"):
        return err
    data = _safe_joe("/v2/server/systems", _auth_data())
    if isinstance(data, dict) and data.get("error"):
        return data
    systems = data if isinstance(data, list) else data
    return {"systems": systems}


@mcp.tool()
@versioned
def joesandbox_account() -> dict:
    """Show Joe Sandbox Cloud account info (quota / plan). Cloud only."""
    if err := _need("JOESANDBOX_API_KEY"):
        return err
    data = _safe_joe("/v2/account/info", _auth_data())
    if isinstance(data, dict) and data.get("error"):
        return data
    return {"account": data}


@mcp.tool()
@versioned
def joesandbox_online() -> dict:
    """Check whether Joe Sandbox analysis servers are online (not maintenance)."""
    if err := _need("JOESANDBOX_API_KEY"):
        return err
    data = _safe_joe("/v2/server/online", _auth_data())
    if isinstance(data, dict) and data.get("error"):
        return data
    # API returns boolean true/false in data
    return {"online": bool(data)}


if __name__ == "__main__":
    log.info("Joe Sandbox MCP starting (api=%s)", _api_base())
    mcp.run()
