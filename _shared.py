"""
Shared infrastructure for cti-feeds MCP sub-servers.

Provides Key Vault credential resolution, HTTP helpers, and logging setup.
Every sub-server imports from here rather than duplicating the plumbing.
"""

import functools
import logging
import os
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any, Callable, Optional

import httpx

from vault_names import get_mapped_secret, resolve_key_vault_user

# ---------------------------------------------------------------------------
# Logging — stderr only. stdout is the MCP JSON-RPC transport.
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    stream=sys.stderr,
    format="%(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("cti-feeds")
# Azure/httpx HTTP dumps drown MCP startup logs and slow Claude Desktop connect.
for _noisy in (
    "azure",
    "azure.identity",
    "azure.core.pipeline.policies.http_logging_policy",
    "httpx",
    "httpcore",
):
    logging.getLogger(_noisy).setLevel(logging.WARNING)

# ---------------------------------------------------------------------------
# Build stamp — stamped onto every MCP tool response so clients can confirm
# which checkout/process is answering (ISO UTC + short git SHA).
# ---------------------------------------------------------------------------

def _compute_server_version() -> str:
    repo = os.path.dirname(os.path.abspath(__file__))
    sha = "unknown"
    try:
        sha = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=repo,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip() or "unknown"
    except Exception:
        pass
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"{ts}+{sha}"


SERVER_VERSION = _compute_server_version()


def stamp(payload: Any) -> Any:
    """Attach server_version to a dict tool result (non-dicts unchanged)."""
    if isinstance(payload, dict):
        out = dict(payload)
        out["server_version"] = SERVER_VERSION
        return out
    return payload


def versioned(fn: Callable) -> Callable:
    """Decorator for @mcp.tool handlers — stamps server_version on dict returns."""

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        return stamp(fn(*args, **kwargs))

    return wrapper

# ---------------------------------------------------------------------------
# Key Vault secret mapping (env name → vault secret name)
# ---------------------------------------------------------------------------

SECRET_MAP = {
    "SHODAN_API_KEY":     "shodan-api-key",
    "NVD_API_KEY":        "nvd-api-key",
    "INTEL471_CLIENT_ID":     "intel471-client-id",
    "INTEL471_CLIENT_SECRET": "intel471-client-secret",
    "CLAROTY_API_TOKEN":  "claroty-api-token",
    "CLAROTY_API_HOST":   "claroty-api-host",
    "RAPID7_API_KEY":     "rapid7-api-key",
    "RAPID7_REGION":      "rapid7-region",
    "RAPIDAPI_ICS_KEY":   "rapidapi-ics-key",
    "RAPIDAPI_ICS_HOST":  "rapidapi-ics-host",
    "HISAC_TAXII_URL":    "hisac-taxii-url",
    "HISAC_USERNAME":     "hisac-username",
    "HISAC_PASSWORD":     "hisac-password",
    "TQ_URL":             "threatq-url",
    "TQ_CLIENT_ID":       "threatq-client-id",
    "TQ_CLIENT_SECRET":   "threatq-client-secret",
    "UMBRELLA_API_KEY":            "umbrella-api-key",
    "UMBRELLA_API_SECRET":         "umbrella-api-secret",
    "UMBRELLA_INVESTIGATE_TOKEN":  "umbrella-investigate-token",
    "URLSCAN_API_KEY":             "urlscan-api-key",
    "JOESANDBOX_API_KEY":          "joesandbox-api-key",
    "JOESANDBOX_API_URL":          "joesandbox-api-url",
    "HYBRID_ANALYSIS_API_KEY":     "hybrid-analysis-api-key",
    "HYBRID_ANALYSIS_API_URL":     "hybrid-analysis-api-url",
}

_SECRETS: dict[str, str] = {}

TIMEOUT = httpx.Timeout(30.0, connect=10.0)
MAX_ITEMS = 100


def _load_secrets() -> None:
    """Populate _SECRETS from Azure Key Vault at startup. Never raises."""
    vault_url = os.environ.get("KEY_VAULT_URL", "").strip()
    if not vault_url:
        log.info("KEY_VAULT_URL not set; using environment variables only")
        return
    user, user_err = resolve_key_vault_user()
    if user_err:
        log.warning("%s", user_err)
    elif user:
        log.info("key vault user: %s", user)
    try:
        from azure.identity import DefaultAzureCredential
        from azure.keyvault.secrets import SecretClient
        from azure.core.exceptions import ResourceNotFoundError, HttpResponseError

        client = SecretClient(vault_url=vault_url,
                              credential=DefaultAzureCredential())
        found, missing = 0, []
        for env_name, secret_name in SECRET_MAP.items():
            try:
                value, used = get_mapped_secret(client, env_name, secret_name)
                _SECRETS[env_name] = value
                found += 1
                if used != secret_name:
                    log.info("using personal secret %s for %s", used, env_name)
            except ResourceNotFoundError:
                missing.append(env_name)
                log.debug("secret not found: %s", secret_name)
            except HttpResponseError as e:
                log.warning("cannot read %s: HTTP %s", secret_name,
                            getattr(e, "status_code", "?"))
                missing.append(env_name)
        log.info("key vault: loaded %d of %d secrets", found, len(SECRET_MAP))
        if missing:
            log.info("not found in vault: %s", ", ".join(missing))
    except Exception as e:
        log.warning("key vault unavailable (%s); "
                    "falling back to environment variables",
                    type(e).__name__)


_load_secrets()


def _reload_secrets() -> None:
    """Clear cached vault secrets and reload (e.g. after a 401/403)."""
    _SECRETS.clear()
    _load_secrets()


# ---------------------------------------------------------------------------
# Credential helpers
# ---------------------------------------------------------------------------

def _env(name: str) -> Optional[str]:
    val = os.environ.get(name) or _SECRETS.get(name)
    return val.strip() if val else None


def _need(*names: str) -> Optional[dict]:
    """Return an error dict if any required env var is missing."""
    missing = [n for n in names if not _env(n)]
    if missing:
        return {"error": f"missing credentials: {', '.join(missing)}"}
    return None


def _claroty_base() -> str:
    """xDome API base URL (not the dashboard host).

    Key Vault sometimes stores https://{tenant}.dashboard.claroty.com, which
    returns HTML 403 for /api/v1/*. Regional API hosts are e.g.
    https://api.claroty.com (US) or https://eu.api.claroty.com (EU).
    """
    host = (_env("CLAROTY_API_HOST") or "https://api.claroty.com").rstrip("/")
    if ".dashboard.claroty.com" in host:
        log.warning(
            "CLAROTY_API_HOST is a dashboard URL (%s); using https://api.claroty.com. "
            "Update Key Vault secret claroty-api-host to the regional API host.",
            host,
        )
        return "https://api.claroty.com"
    return host


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def _get(url: str, **kwargs) -> Any:
    with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as c:
        r = c.get(url, **kwargs)
        r.raise_for_status()
        return r.json()


def _post(url: str, **kwargs) -> Any:
    with httpx.Client(timeout=TIMEOUT, follow_redirects=True) as c:
        r = c.post(url, **kwargs)
        r.raise_for_status()
        return r.json()


def _safe(fn, *args, **kwargs) -> Any:
    """Turn transport errors into readable results rather than tool crashes."""
    try:
        return fn(*args, **kwargs)
    except httpx.HTTPStatusError as e:
        return {
            "error": f"HTTP {e.response.status_code}",
            "detail": e.response.text[:500],
        }
    except httpx.HTTPError as e:
        return {"error": "request failed", "detail": str(e)[:300]}
