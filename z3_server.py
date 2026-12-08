"""Z3 MCP server — formal proofs with the Z3 SMT solver.

Lets Claude prove or refute claims instead of reasoning about them by feel:
does a conclusion follow, do these rules contradict each other, can this
detection logic miss a case. Runs fully locally: no network, no API key,
no Key Vault secret.

Local (Claude Desktop, Claude Code):  uv run z3_server.py
Hosted (claude.ai connector):         Z3_MCP_TOKEN=<secret> uv run z3_server.py --http
HTTP mode refuses to start without a token of at least 32 characters, and
every request must send "Authorization: Bearer <token>".
"""

import argparse
import hmac
import os
import sys

from fastmcp import FastMCP

import z3_core
from _shared import versioned

mcp = FastMCP("z3")

MAX_TIMEOUT_MS = 45000


def _timeout(ms: int) -> int:
    return max(1, min(int(ms), MAX_TIMEOUT_MS))


@mcp.tool()
@versioned
def z3_entails(premises: list[str], conclusion: str, timeout_ms: int = 30000) -> dict:
    """Prove whether a conclusion follows from premises (propositional logic).

    Use when an analyst asks "if A and B hold, does C always follow?" — for
    example, whether an alert condition is implied by a detection's stage
    logic, or whether one rule's firing guarantees another's. Returns
    entails=true, or entails=false with a counterexample: an assignment where
    every premise holds and the conclusion fails.

    Formula syntax: names, true, false, ~ (not), & (and), | (or),
    -> (implies), <-> (iff), parentheses. Example: "(s1 & (s2 | s3)) -> alert".
    """
    try:
        return z3_core.entails(premises, conclusion, _timeout(timeout_ms))
    except ValueError as e:
        return {"error": "bad_formula", "detail": str(e)}


@mcp.tool()
@versioned
def z3_check_consistency(formulas: list[str], timeout_ms: int = 30000) -> dict:
    """Check whether a set of rules or requirements can all be true at once.

    Use to find contradictions in detection logic, allow/deny policies,
    suppression lists or requirements. Returns consistent=true with an example
    assignment, or consistent=false with the smallest set of formulas that
    clash. Same formula syntax as z3_entails.
    """
    try:
        return z3_core.consistent(formulas, _timeout(timeout_ms))
    except ValueError as e:
        return {"error": "bad_formula", "detail": str(e)}


@mcp.tool()
@versioned
def z3_smt_prove(smtlib_source: str, timeout_ms: int = 30000) -> dict:
    """Run an SMT-LIB v2 script for claims involving numbers, time or ranges.

    Use for time windows, thresholds, bucket boundaries, counters, IP or port
    ranges and integer arithmetic — e.g. "can two events less than 15 minutes
    apart land in different 15 minute buckets?". To prove a claim, assert its
    negation: unsat means the claim holds in every case; sat returns a
    counterexample model; unknown is never a proof. Capped at 45 seconds.
    """
    try:
        return z3_core.smt(smtlib_source, _timeout(timeout_ms))
    except Exception as e:  # z3 parse errors raise Z3Exception
        return {"error": "bad_smtlib", "detail": str(e)[:500]}


TOKEN_ENV = "Z3_MCP_TOKEN"
MIN_TOKEN_LEN = 32


class BearerTokenMiddleware:
    """ASGI middleware: reject any HTTP request without the right bearer token.

    An unauthenticated MCP endpoint answers initialize and tools/list for
    anyone who finds the URL, so HTTP mode never runs without this.
    """

    def __init__(self, app, token: str):
        self.app = app
        self._token = token.encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":  # lifespan events pass through
            return await self.app(scope, receive, send)
        auth = b""
        for name, value in scope.get("headers") or []:
            if name == b"authorization":
                auth = value
                break
        scheme, _, presented = auth.partition(b" ")
        if scheme.lower() != b"bearer" or not hmac.compare_digest(presented.strip(), self._token):
            body = b'{"error":"unauthorized"}'
            await send({
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"www-authenticate", b'Bearer realm="z3"'),
                    (b"content-length", str(len(body)).encode()),
                ],
            })
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)


def http_app(token: str):
    """The MCP endpoint at /mcp, wrapped in bearer token authentication."""
    return BearerTokenMiddleware(mcp.http_app(path="/mcp"), token)


def _require_token() -> str:
    token = os.environ.get(TOKEN_ENV, "").strip()
    if len(token) < MIN_TOKEN_LEN:
        sys.exit(
            f"HTTP mode needs {TOKEN_ENV} set to a random secret of at least "
            f"{MIN_TOKEN_LEN} characters. Generate one with:\n"
            '  python -c "import secrets; print(secrets.token_urlsafe(32))"'
        )
    return token


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Z3 MCP server")
    ap.add_argument("--http", action="store_true",
                    help="serve streamable HTTP at /mcp (requires Z3_MCP_TOKEN)")
    ap.add_argument("--host", default="127.0.0.1",
                    help="bind address for --http (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args(argv)
    if not args.http:
        mcp.run()  # stdio: no network port at all
        return
    token = _require_token()
    import uvicorn
    uvicorn.run(http_app(token), host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
