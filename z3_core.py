"""Z3 solver logic behind z3_server.py (no network, no credentials).

Three checks, each returning a plain dict:
  smt(script)                    run an SMT-LIB v2 script: sat, unsat or unknown, plus a model
  entails(premises, conclusion)  does the conclusion follow? If not, a counterexample
  consistent(formulas)           can all hold together? If not, a minimal conflicting subset

Propositional formulas use: names, true, false, ~ or ! or not, & or and, | or or,
-> (implies), <-> (iff), and parentheses. Example: "(a & b) -> c".
"""
import re
import z3

DEFAULT_TIMEOUT_MS = 30000


def _solver(timeout_ms):
    s = z3.Solver()
    s.set('timeout', int(timeout_ms))
    return s


def _model_dict(model):
    return {str(d.name()): str(model[d]) for d in sorted(model.decls(), key=lambda d: str(d.name()))}


# ---------- SMT-LIB ----------

def smt(script, timeout_ms=DEFAULT_TIMEOUT_MS):
    """Run an SMT-LIB v2 script. (check-sat) and (get-model) lines are optional."""
    body = re.sub(r'\(\s*(check-sat|get-model|exit|set-option[^)]*)\s*\)', '', script)
    s = _solver(timeout_ms)
    s.add(z3.parse_smt2_string(body))
    r = s.check()
    out = {'result': str(r)}
    if r == z3.sat:
        out['model'] = _model_dict(s.model())
    elif r == z3.unknown:
        out['reason'] = s.reason_unknown()
    out['meaning'] = {
        'sat': 'The assertions can all be true; the model is one example.',
        'unsat': 'The assertions can never all be true. If you asserted the negation of a claim, the claim is proved.',
        'unknown': 'Z3 could not decide (timeout or undecidable fragment). This is not a proof either way.',
    }[str(r)]
    return out


# ---------- propositional parser ----------

_TOK = re.compile(r'\s*(<->|->|[()~!&|]|[A-Za-z_][A-Za-z0-9_.]*)')


def _tokens(text):
    pos, out = 0, []
    text = text.strip()
    while pos < len(text):
        m = _TOK.match(text, pos)
        if not m:
            raise ValueError(f'cannot read formula at: {text[pos:]!r}')
        out.append(m.group(1))
        pos = m.end()
    return out


class _Parser:
    """iff < implies (right assoc) < or < and < not < atom"""
    def __init__(self, text, env):
        self.t, self.i, self.env = _tokens(text), 0, env

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self, want=None):
        tok = self.peek()
        if tok is None or (want and tok.lower() != want):
            raise ValueError(f'expected {want or "more input"}, got {tok!r}')
        self.i += 1
        return tok

    def parse(self):
        e = self.iff()
        if self.peek() is not None:
            raise ValueError(f'unexpected {self.peek()!r}')
        return e

    def iff(self):
        e = self.imp()
        while self.peek() == '<->':
            self.take(); e = e == self.imp()
        return e

    def imp(self):
        e = self.orr()
        if self.peek() == '->':
            self.take(); return z3.Implies(e, self.imp())
        return e

    def orr(self):
        e = self.andd()
        while self.peek() is not None and self.peek().lower() in ('|', 'or'):
            self.take(); e = z3.Or(e, self.andd())
        return e

    def andd(self):
        e = self.nott()
        while self.peek() is not None and self.peek().lower() in ('&', 'and'):
            self.take(); e = z3.And(e, self.nott())
        return e

    def nott(self):
        if self.peek() is not None and self.peek().lower() in ('~', '!', 'not'):
            self.take(); return z3.Not(self.nott())
        return self.atom()

    def atom(self):
        tok = self.take()
        if tok == '(':
            e = self.iff(); self.take(')'); return e
        low = tok.lower()
        if low == 'true':
            return z3.BoolVal(True)
        if low == 'false':
            return z3.BoolVal(False)
        if low in ('and', 'or', 'not') or tok in ')&|~!':
            raise ValueError(f'unexpected {tok!r}')
        return self.env.setdefault(tok, z3.Bool(tok))


def parse(formula, env=None):
    return _Parser(formula, {} if env is None else env).parse()


# ---------- entailment and consistency ----------

def entails(premises, conclusion, timeout_ms=DEFAULT_TIMEOUT_MS):
    """premises AND NOT conclusion unsatisfiable  <=>  the conclusion follows."""
    env = {}
    ps = [parse(p, env) for p in premises]
    c = parse(conclusion, env)
    s = _solver(timeout_ms)
    s.add(*ps)
    s.add(z3.Not(c))
    r = s.check()
    if r == z3.unsat:
        return {'entails': True, 'meaning': 'The conclusion follows from the premises in every case.'}
    if r == z3.sat:
        m = s.model()
        cex = {k: bool(z3.is_true(m.eval(v, model_completion=True))) for k, v in sorted(env.items())}
        return {'entails': False, 'counterexample': cex,
                'meaning': 'Not entailed: this assignment makes every premise true and the conclusion false.'}
    return {'entails': None, 'reason': s.reason_unknown(), 'meaning': 'Undecided (timeout). Not a proof either way.'}


def consistent(formulas, timeout_ms=DEFAULT_TIMEOUT_MS):
    """Can every formula hold at once? If not, return a minimal conflicting subset."""
    env = {}
    exprs = [parse(f, env) for f in formulas]
    s = _solver(timeout_ms)
    s.set('core.minimize', True)
    marks = [z3.Bool(f'__f{i}') for i in range(len(exprs))]
    for m, e in zip(marks, exprs):
        s.add(z3.Implies(m, e))
    r = s.check(*marks)
    if r == z3.sat:
        m = s.model()
        return {'consistent': True,
                'example': {k: bool(z3.is_true(m.eval(v, model_completion=True))) for k, v in sorted(env.items())},
                'meaning': 'All formulas can be true together; the example shows how.'}
    if r == z3.unsat:
        core = sorted(int(str(c)[3:]) for c in s.unsat_core())
        return {'consistent': False, 'conflict': [formulas[i] for i in core],
                'meaning': 'These formulas cannot all be true; removing any one of the listed ones may resolve it.'}
    return {'consistent': None, 'reason': s.reason_unknown(), 'meaning': 'Undecided (timeout).'}
