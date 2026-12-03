"""
Local Verity471 stream probe for Intel 471.

Reads intel471-client-id / intel471-client-secret from Key Vault (or env)
and hits the five Titan-parity streams. Prints HTTP status + sample field
keys only — never prints secret values or full report bodies.

Run:
  $env:KEY_VAULT_URL = "https://your-keyvault-name.vault.azure.net/"
  uv run probe_intel471.py
"""

from __future__ import annotations

import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Keep probe output readable — vault/httpx INFO is noisy here.
logging.disable(logging.INFO)

from intel471_client import (
    STREAM_BREACH_ALERT,
    STREAM_INDICATORS,
    STREAM_INFO,
    STREAM_MALWARE,
    STREAM_SPOT,
    creds_needed,
    lookback_ms,
    probe_stream,
)


STREAMS = [
    ("breach-alert", STREAM_BREACH_ALERT, None),
    ("spot", STREAM_SPOT, None),
    ("malware", STREAM_MALWARE, None),
    ("info", STREAM_INFO, None),
    ("indicators", STREAM_INDICATORS, {"threat_type": "malware"}),
]


def _credential_hint() -> str:
    """Show that creds resolved without revealing values."""
    from _shared import _env
    cid = _env("INTEL471_CLIENT_ID") or ""
    csec = _env("INTEL471_CLIENT_SECRET") or ""
    cid_hint = f"set ({len(cid)} chars)" if cid else "missing"
    csec_hint = f"set ({len(csec)} chars)" if csec else "missing"
    return f"client_id={cid_hint}, client_secret={csec_hint}"


def main() -> int:
    print("=" * 64)
    print("Intel 471 Verity471 stream probe")
    print("host: https://api.intel471.cloud")
    print("=" * 64)
    print()

    if err := creds_needed():
        print(f"  SKIP: {err.get('error')}")
        print("  Set KEY_VAULT_URL (and az login) or INTEL471_CLIENT_ID / "
              "INTEL471_CLIENT_SECRET in the environment.")
        return 1

    print(f"  credentials: {_credential_hint()}")
    from_ms = lookback_ms(1)
    print(f"  from (ms):   {from_ms}  (1-day lookback)")
    print()

    failed = 0
    for name, path, extra in STREAMS:
        result = probe_stream(path, size=1, from_ms=from_ms, extra=extra)
        ok = result.get("ok")
        status = result.get("status")
        mark = "+" if ok else "X"
        keys = ",".join(result.get("sample_keys") or []) or "-"
        line = (
            f"  [{mark}] {name:14s}  HTTP {status:<4}  "
            f"page_len={result.get('page_len', 0)}  "
            f"count={result.get('count', '?')}  "
            f"keys=[{keys}]"
        )
        print(line)
        if not ok:
            failed += 1
            detail = result.get("detail")
            if detail:
                print(f"       detail: {detail[:180]}")

    print()
    print("-" * 64)
    if failed:
        print(f"  {failed} stream(s) failed")
        return 1
    print("  all five streams returned HTTP 200")
    return 0


if __name__ == "__main__":
    sys.exit(main())
