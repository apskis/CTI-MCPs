"""Z3 MCP server — formal proofs with the Z3 SMT solver.

Lets Claude prove or refute claims instead of reasoning about them by feel:
does a conclusion follow, do these rules contradict each other, can this
detection logic miss a case. Runs fully locally: no network, no API key,
no Key Vault secret.
"""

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


if __name__ == "__main__":
    mcp.run()
