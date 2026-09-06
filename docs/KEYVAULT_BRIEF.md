# Implementation brief: Key Vault credential loading for cti-feeds MCP server

Paste this whole file into Cursor's composer (Cmd+I / Ctrl+I) with `server.py`
and `pyproject.toml` in context. It is written as a spec, not a conversation, so
Cursor should be able to work through it top to bottom.

---

## Context

`server.py` is a FastMCP stdio server that exposes threat intelligence vendor
APIs as MCP tools for Claude Desktop. It currently reads every credential from
environment variables through two helpers near the top of the file:

```python
def _env(name: str) -> Optional[str]:
    val = os.environ.get(name)
    return val.strip() if val else None

def _need(*names: str) -> Optional[dict]:
    missing = [n for n in names if not _env(n)]
    if missing:
        return {"error": f"missing credentials: {', '.join(missing)}"}
    return None
```

Those credentials already live in an Azure Key Vault. Keeping a second copy in a
`.env` on disk is the thing we are eliminating.

## Goal

Resolve credentials from Azure Key Vault at startup, keep them in memory only,
and fall back to environment variables when the vault is unavailable. Every
existing tool function must keep working with **no change to its signature or
body**. The swap happens entirely inside `_env`.

## Requirements

### 1. Add dependencies

In `pyproject.toml`, add to `dependencies`:

```
"azure-identity>=1.17.0",
"azure-keyvault-secrets>=4.8.0",
```

### 2. Secret name mapping

Key Vault secret names use hyphens; the code uses upper snake case. Define an
explicit mapping rather than transforming names algorithmically, so a rename in
either place fails loudly instead of silently returning nothing.

```python
SECRET_MAP = {
    "SHODAN_API_KEY":     "shodan-api-key",
    "NVD_API_KEY":        "nvd-api-key",
    "INTEL471_EMAIL":     "intel471-email",
    "INTEL471_API_KEY":   "intel471-api-key",
    "CLAROTY_API_TOKEN":  "claroty-api-token",
    "CLAROTY_API_HOST":   "claroty-api-host",
    "RAPID7_API_KEY":     "rapid7-api-key",
    "RAPID7_REGION":      "rapid7-region",
    "RAPIDAPI_ICS_KEY":   "rapidapi-ics-key",
    "RAPIDAPI_ICS_HOST":  "rapidapi-ics-host",
    "HISAC_API_KEY":      "hisac-api-key",
    "HISAC_BASE_URL":     "hisac-base-url",
}
```

Confirm each of these against the actual vault before finishing; some may not
exist yet, and that must not be fatal.

### 3. Credential resolution order

For any name requested through `_env`:

1. **Process environment first.** An explicitly exported variable always wins,
   so a single credential can be overridden for testing without touching the
   vault.
2. **Key Vault cache second.**
3. Return `None` if neither has it. `_need` already turns that into a readable
   tool error, so no other change is needed for missing credentials.

### 4. Startup fetch, not lazy fetch

Fetch all secrets once at import time into a module level dict. Do not call the
vault per tool invocation.

Rationale: Claude Desktop spawns the process and expects it to be responsive
immediately. A per call vault round trip adds latency to every tool and burns
Key Vault request quota. Secrets that rotate mid session are an acceptable
tradeoff; the process restarts whenever Claude Desktop restarts.

### 5. Authentication

Use `DefaultAzureCredential` so the same code works from an interactive `az login`
session on the workstation and from a managed identity if this is ever hosted.

Vault URL comes from the `KEY_VAULT_URL` environment variable. If it is unset,
skip Key Vault entirely and run in environment only mode. That keeps the server
usable for anyone who clones the repo without Azure access.

### 6. Never write to stdout

**This is the one that will silently break everything if missed.** The MCP stdio
transport uses stdout for JSON-RPC framing. Any stray `print()` corrupts the
stream and Claude Desktop reports a cryptic parse failure or transport close.

All diagnostics go to `stderr` via the `logging` module configured with a
`StreamHandler(sys.stderr)`. Claude Desktop captures stderr into
`mcp-server-cti-feeds.log`, which is where these messages should show up.

### 7. Never log secret values

Log the secret **name** and whether it resolved. Never the value, never a
prefix, never a length. Startup should produce something like:

```
INFO cti-feeds: key vault <vault-name>: loaded 10 of 12 secrets
INFO cti-feeds: not found in vault: HISAC_API_KEY, HISAC_BASE_URL
```

### 8. Failure handling

| Failure | Behavior |
|---|---|
| `KEY_VAULT_URL` unset | Log at INFO, run in environment only mode |
| `DefaultAzureCredential` finds no credential | Log at WARNING, fall back to environment, do not raise |
| Vault unreachable or DNS failure | Log at WARNING, fall back to environment, do not raise |
| Individual secret missing (404) | Log at DEBUG, continue with the rest |
| Access denied on a secret (403) | Log at WARNING with the secret name, continue |

The server must always start. A tool whose credential did not resolve returns
its normal `missing credentials` error when called. A server that refuses to
start gives Claude Desktop nothing but "Server disconnected."

## Implementation sketch

```python
import logging, sys

logging.basicConfig(
    level=logging.INFO,
    stream=sys.stderr,
    format="%(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("cti-feeds")

_SECRETS: dict[str, str] = {}


def _load_secrets() -> None:
    """Populate _SECRETS from Key Vault. Never raises."""
    vault_url = os.environ.get("KEY_VAULT_URL", "").strip()
    if not vault_url:
        log.info("KEY_VAULT_URL not set; using environment variables only")
        return
    try:
        from azure.identity import DefaultAzureCredential
        from azure.keyvault.secrets import SecretClient
        from azure.core.exceptions import ResourceNotFoundError, HttpResponseError

        client = SecretClient(vault_url=vault_url,
                              credential=DefaultAzureCredential())
        found, missing = 0, []
        for env_name, secret_name in SECRET_MAP.items():
            try:
                _SECRETS[env_name] = client.get_secret(secret_name).value
                found += 1
            except ResourceNotFoundError:
                missing.append(env_name)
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


def _env(name: str) -> Optional[str]:
    val = os.environ.get(name) or _SECRETS.get(name)
    return val.strip() if val else None


_load_secrets()  # call before mcp.run(), at module scope
```

Note the bare `except Exception` on the outer block. That is deliberate here:
credential chain failures surface as a wide variety of exception types, and none
of them should stop the server from starting.

## Also update

**`.env.example`** — replace the credential list with:

```
# Preferred: pull credentials from Azure Key Vault.
# Run `az login` first so DefaultAzureCredential can authenticate.
KEY_VAULT_URL=https://<vault-name>.vault.azure.net/

# Any variable set here overrides the vault value for that one credential.
# Leave blank when using Key Vault.
```

Keep the full variable list below that, commented out, so the fallback path is
still documented.

**`README.md`** — add a short "Credentials" section covering the resolution
order, the `az login` prerequisite, and the secret name mapping table.

## Acceptance criteria

1. `uv run server.py` starts cleanly with `KEY_VAULT_URL` set and `az login` done,
   and the log shows the loaded count.
2. It also starts cleanly with `KEY_VAULT_URL` unset, and with it set to a
   bogus URL. Neither raises.
3. No credential value appears anywhere in the log output.
4. `nvd_cve("CVE-2024-3400")` returns real data with no `.env` file present.
5. Setting `SHODAN_API_KEY` in the shell overrides the vault value for that call.
6. Nothing is written to stdout at any point. Check with:
   `uv run server.py < /dev/null > stdout.txt 2> stderr.txt` — `stdout.txt`
   should be empty.
7. No tool function signature or body changed.

## Out of scope

Do not add secret rotation, caching to disk, a refresh timer, or a new tool for
managing secrets. This change is confined to credential resolution.
