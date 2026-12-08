"""Z3 server: proofs, counterexamples, conflicts and input errors."""

from __future__ import annotations

import z3_server as srv
from _shared import SERVER_VERSION


def test_entails_true():
    out = srv.z3_entails(["a -> b", "a"], "b")
    assert out["entails"] is True
    assert out["server_version"] == SERVER_VERSION


def test_entails_counterexample():
    out = srv.z3_entails(
        ["sigma <-> (s1 & s2 & s3)", "spl <-> (s1 & (s2 | s3))"], "spl -> sigma"
    )
    assert out["entails"] is False
    cex = out["counterexample"]
    assert cex["spl"] is True and cex["sigma"] is False


def test_consistency_conflict():
    out = srv.z3_check_consistency(["a", "a -> b", "~b", "c"])
    assert out["consistent"] is False
    assert sorted(out["conflict"]) == sorted(["a", "a -> b", "~b"])


def test_smt_bucket_boundary_sat():
    script = """
    (declare-const t1 Int) (declare-const t2 Int)
    (assert (>= t1 0)) (assert (>= t2 t1)) (assert (< (- t2 t1) 900))
    (assert (not (= (div t1 900) (div t2 900))))
    (check-sat)
    """
    out = srv.z3_smt_prove(script)
    assert out["result"] == "sat"
    t1, t2 = int(out["model"]["t1"]), int(out["model"]["t2"])
    assert t2 - t1 < 900 and t1 // 900 != t2 // 900


def test_smt_sliding_window_unsat():
    script = """
    (declare-const t1 Int) (declare-const t2 Int)
    (define-fun seen ((now Int) (u Int)) Bool (and (<= u now) (< (- now u) 900)))
    (assert (>= t1 0)) (assert (>= t2 t1)) (assert (< (- t2 t1) 900))
    (assert (not (seen t2 t1)))
    """
    assert srv.z3_smt_prove(script)["result"] == "unsat"


def test_bad_inputs_return_errors():
    assert srv.z3_entails(["a &"], "b")["error"] == "bad_formula"
    assert srv.z3_smt_prove("(assert (> x")["error"] == "bad_smtlib"


def test_timeout_is_capped():
    assert srv._timeout(10**9) == srv.MAX_TIMEOUT_MS
    assert srv._timeout(0) == 1
