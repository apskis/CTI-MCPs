"""Key Vault secret names for shared and per-person credentials.

Most secrets are shared by the team. Shodan, Falcon, Splunk, urlscan, and Jira
may have a personal copy named ``{shared-name}-{KEY_VAULT_USER}``. That copy is
tried first. If it is missing, the shared secret is used.
"""

from __future__ import annotations

import os
import re

# Env vars that honor KEY_VAULT_USER. Everything else stays on the shared name.
PERSONAL_ENV_NAMES = frozenset({
    "SHODAN_API_KEY",
    "FALCON_CLIENT_ID",
    "FALCON_CLIENT_SECRET",
    "FALCON_BASE_URL",
    "AUTH_HEADER",
    "URLSCAN_API_KEY",
    "JIRA_PERSONAL_TOKEN",
})

_USER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,40}\Z")


def resolve_key_vault_user() -> tuple[str, str | None]:
    """Return ``(user, error)``.

    ``user`` is empty when ``KEY_VAULT_USER`` is unset or not a safe secret
    suffix. ``error`` is a short message in the invalid case.
    """
    raw = os.environ.get("KEY_VAULT_USER", "").strip()
    if not raw:
        return "", None
    if not _USER_RE.fullmatch(raw):
        return "", (
            "KEY_VAULT_USER must be 1-41 letters, digits, or hyphens; "
            "personal secret names will not be used"
        )
    return raw, None


def secret_candidates(env_name: str, secret_name: str) -> list[str]:
    """Vault secret names to try, personal name first when it applies."""
    user, _err = resolve_key_vault_user()
    if user and env_name in PERSONAL_ENV_NAMES:
        return [f"{secret_name}-{user}", secret_name]
    return [secret_name]


def get_mapped_secret(client, env_name: str, secret_name: str) -> tuple[str, str]:
    """Read the first existing candidate. Returns ``(value, secret_name_used)``.

    Raises ``ResourceNotFoundError`` when every candidate is missing, and
    ``HttpResponseError`` on any other Key Vault HTTP failure.
    """
    from azure.core.exceptions import ResourceNotFoundError

    last_missing: Exception | None = None
    for candidate in secret_candidates(env_name, secret_name):
        try:
            return client.get_secret(candidate).value, candidate
        except ResourceNotFoundError as exc:
            last_missing = exc
    if last_missing:
        raise last_missing
    raise ResourceNotFoundError(message=f"{secret_name} not found")
