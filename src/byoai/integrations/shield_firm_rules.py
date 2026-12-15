"""A firm's own sensitive terms, matched on this computer (spec P-1b).

Coriqo sends a ``firm_rules`` block inside the signed managed policy::

    {"version": 1, "hash": "hmac-sha256", "key": "<hex>", "regex_timeout_ms": 5,
     "rules": [{"id": "fr_1a2b3c4d", "name": "...", "kind": "...", "action": "flag|warn|redact|block",
                "reason": "...", "confidential": true,
                "match": {"type": "tokens", "tokens": [[digest, ...], ...]}      # keyed digests
                       | {"type": "terms", "terms": ["plain term", ...]}         # not confidential
                       | {"type": "regex", "pattern": "..."}}]}

A message is split into tokens (:func:`normalise_tokens`, the same rule as Coriqo's), each token is keyed-hashed
with the block's key, and a rule matches when its digests appear as consecutive tokens. The word a confidential
rule holds never reaches this computer. A record made here carries ``firm:<id>`` and never the matched text.

A regex entry has a per-message time budget. Python cannot interrupt a running ``re`` call, so the budget is checked
between matches and after each call: a pattern that overruns is skipped for the rest of this process and recorded as
``firm:timeout:<id>``. Its length is capped too, so one overrun stays short.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import time
import unicodedata

ACTIONS = ("flag", "warn", "redact", "block")
MAX_RULES = 1000
MAX_TOKENS = 400_000  # a message over this is read up to here; the oversize flag already marks it
MAX_REGEX_INPUT = 200_000
_TOKEN = re.compile(r"[^\W_]+")
_KEY = re.compile(r"[0-9a-f]{32,128}")
_ID = re.compile(r"fr_[0-9a-f]{8}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
#: Patterns that ran over their budget in this process (skipped from then on).
_OVERRAN: set[tuple[str, str]] = set()


def normalise_tokens(text: str) -> list[str]:
    """The tokens a term or a message is matched on: NFKC, lower case, runs of letters and digits.
    Same as ``normalise_tokens`` in Coriqo's ``api/domains/shield/sensitive_terms.py``."""
    return _TOKEN.findall(unicodedata.normalize("NFKC", text).casefold())


def token_digest(key: str, token: str) -> str:
    return hmac.new(bytes.fromhex(key), token.encode("utf-8"), hashlib.sha256).hexdigest()


def clean_firm_rules(raw: object) -> dict | None:
    """The block as a device will use it, or None when it is not usable (a bad block is ignored, never half
    applied). Raises nothing."""
    try:
        validate_firm_rules(raw)
    except ValueError:
        return None
    return raw  # type: ignore[return-value]


def validate_firm_rules(raw: object) -> None:
    """ValueError naming the problem; used for a signed policy, which is refused whole when this fails."""
    if not isinstance(raw, dict):
        raise ValueError("firm_rules must be an object")
    if raw.get("version") != 1 or raw.get("hash") != "hmac-sha256":
        raise ValueError("firm_rules has a version or hash this agent does not know")
    if not isinstance(raw.get("key"), str) or not _KEY.fullmatch(raw["key"]):
        raise ValueError("firm_rules key must be hex")
    t = raw.get("regex_timeout_ms")
    if isinstance(t, bool) or not isinstance(t, int) or not 1 <= t <= 100:
        raise ValueError("firm_rules regex_timeout_ms must be 1 to 100")
    rules = raw.get("rules")
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise ValueError("firm_rules rules must be a list")
    seen: set[str] = set()
    for r in rules:
        if not isinstance(r, dict) or not isinstance(r.get("id"), str) or not _ID.fullmatch(r["id"]) or r["id"] in seen:
            raise ValueError("a firm rule needs a unique id")
        seen.add(r["id"])
        if r.get("action") not in ACTIONS:
            raise ValueError("a firm rule action must be flag, warn, redact or block")
        for f in ("name", "reason"):
            if not isinstance(r.get(f), str) or len(r[f]) > 300:
                raise ValueError(f"a firm rule {f} must be text")
        m = r.get("match")
        if not isinstance(m, dict):
            raise ValueError("a firm rule needs a match")
        if m.get("type") == "tokens":
            seqs = m.get("tokens")
            if not isinstance(seqs, list) or not seqs or not all(
                    isinstance(s, list) and s and len(s) <= 12 and all(isinstance(d, str) and _DIGEST.fullmatch(d) for d in s)
                    for s in seqs):
                raise ValueError("a firm rule token list must hold lists of digests")
        elif m.get("type") == "terms":
            if not isinstance(m.get("terms"), list) or not m["terms"] or not all(isinstance(x, str) for x in m["terms"]):
                raise ValueError("a firm rule term list must hold text")
        elif m.get("type") == "regex":
            if not isinstance(m.get("pattern"), str) or not m["pattern"] or len(m["pattern"]) > 4096:
                raise ValueError("a firm rule pattern must be text")
        else:
            raise ValueError("a firm rule match must be tokens, terms or a pattern")


def action_of(rule: dict) -> str:
    """The policy action for a rule: ``flag`` is the record-only ``log``."""
    return "log" if rule["action"] == "flag" else rule["action"]


def _sequences(rule: dict, key: str) -> list[list[str]]:
    m = rule["match"]
    if m["type"] == "tokens":
        return m["tokens"]
    return [[token_digest(key, t) for t in normalise_tokens(term)] for term in m["terms"] if normalise_tokens(term)]


def _digests(tokens: list[str], key: str) -> list[str]:
    memo: dict[str, str] = {}
    out = []
    for t in tokens:
        d = memo.get(t)
        if d is None:
            d = memo[t] = token_digest(key, t)
        out.append(d)
    return out


def _token_spans(norm: str) -> list[tuple[int, int, str]]:
    """(start, end, token) in the NFKC text ``norm``, folding character by character so a character that folds to
    several still maps back; the tokens equal :func:`normalise_tokens` of the same text."""
    folded: list[str] = []
    frm: list[int] = []
    to: list[int] = []
    for i, ch in enumerate(norm):
        f = ch.casefold()
        folded.append(f)
        frm.extend([i] * len(f))
        to.extend([i + 1] * len(f))
    return [(frm[m.start()], to[m.end() - 1], m.group()) for m in _TOKEN.finditer("".join(folded))]


def _regex_hits(rule: dict, text: str, deadline_ms: int):
    """(spans, timed_out) for one regex rule."""
    pid = (rule["id"], rule["match"]["pattern"])
    if pid in _OVERRAN:
        return [], True
    try:
        rx = re.compile(rule["match"]["pattern"])
    except re.error:
        return [], True
    start = time.perf_counter()
    spans: list[tuple[int, int]] = []
    for m in rx.finditer(text[:MAX_REGEX_INPUT]):
        if m.end() > m.start():
            spans.append(m.span())
        if (time.perf_counter() - start) * 1000 > deadline_ms:
            _OVERRAN.add(pid)
            return [], True
    if (time.perf_counter() - start) * 1000 > deadline_ms:
        _OVERRAN.add(pid)
        return [], True
    return spans, False


def find(text: str, block: dict | None) -> list[dict]:
    """Rules that hit ``text``: ``[{"id", "name", "action", "reason", "timeout": bool}]``. A rule that overran is
    reported with ``timeout`` true and no hit. Never carries matched text."""
    if not block or not text:
        return []
    key = block["key"]
    toks = normalise_tokens(text)[:MAX_TOKENS]
    digs: list[str] | None = None
    out: list[dict] = []
    for r in block["rules"]:
        info = {"id": r["id"], "name": r["name"], "action": action_of(r), "reason": r["reason"], "timeout": False}
        if r["match"]["type"] == "regex":
            spans, timed_out = _regex_hits(r, text, block["regex_timeout_ms"])
            if timed_out:
                out.append({**info, "timeout": True})
            elif spans:
                out.append(info)
            continue
        if digs is None:
            digs = _digests(toks, key)
        if any(_has_run(digs, seq) for seq in _sequences(r, key)):
            out.append(info)
    return out


def _has_run(digs: list[str], seq: list[str]) -> bool:
    n = len(seq)
    first = seq[0]
    for i, d in enumerate(digs):
        if d == first and digs[i:i + n] == seq:
            return True
    return False


def redact(text: str, block: dict | None, state: dict, active) -> tuple[str, list[str]]:
    """Replace what the rules named by ``active`` (a callable on a rule dict) matched with ``[FIRM_n]``.
    Returns the new text and the rule ids that rewrote something. Text is left as it was when nothing hit."""
    if not block or not text:
        return text, []
    key = block["key"]
    norm = unicodedata.normalize("NFKC", text)
    spans = _token_spans(norm)[:MAX_TOKENS]
    digs = _digests([t for _, _, t in spans], key) if spans else []
    hit: list[str] = []
    cuts: list[tuple[int, int, str]] = []
    for r in block["rules"]:
        if not active(r):
            continue
        label = None
        if r["match"]["type"] == "regex":
            found, timed_out = _regex_hits(r, norm, block["regex_timeout_ms"])
            ranges = [] if timed_out else found
        else:
            ranges = []
            for seq in _sequences(r, key):
                n = len(seq)
                for i, d in enumerate(digs):
                    if d == seq[0] and digs[i:i + n] == seq:
                        ranges.append((spans[i][0], spans[i + n - 1][1]))
        if ranges:
            hit.append(r["id"])
            label = state.setdefault("firm", {}).setdefault(r["id"], len(state.get("firm", {})) + 1)
            cuts.extend((a, b, f"[FIRM_{label}]") for a, b in ranges)
    if not cuts:
        return text, []
    out: list[str] = []
    pos = 0
    for a, b, rep in sorted(cuts):
        if a < pos:
            continue
        out.append(norm[pos:a])
        out.append(rep)
        pos = b
    out.append(norm[pos:])
    return "".join(out), hit
