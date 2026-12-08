"""ds_policy_lib · the Data Sentinel Vantage policy library.

Version 2026.49.2 · owner: the evaluate worker session · 7 December 2026

One library compiles a program's policies and judges things against them. It is
pure Python with the standard library only: no database, no network, no file,
no clock and no model. It is given dictionaries and returns dictionaries, and it
logs nothing. What went wrong comes back in its answers as codes and paths, so the
caller decides what may be logged.

    engine   = PolicyEngine(tz, "America/Toronto")  # the installation's time zone: a tzinfo the caller builds, and its
                                                   # IANA name, which a definition's time_zone must match; UTC by default
    compiled = engine.compile(definition)          # as sys_get_policy_definition gives it
    obj      = engine.prepare(facts)               # one object's facts, prepared once
    result   = compiled.evaluate(obj, now)         # now: an aware datetime, passed in, never read
    results  = compiled.evaluate_many(objs, now)

The evaluators, one for each level:

    an object            evaluate / evaluate_many    sensitive_data, retention     built in 2026.49.1
    the rows of a table  (later, inside classify)    data_quality                  not built
    a piece of a request (later, real-time classify) ai_traffic                    not built

The format is architect document 2026-49-36. The rules are in the evaluate
session's reply note 2026.49.1, section 2, and in the case files under tests/cases,
which are the record of what each operator means. In short:

- A test whose fact isn't there is not known. all, any and not work with three
  values (true, false, not known). A policy whose applies_to is false is out of
  scope; whose when is false didn't hit; otherwise, when either is not known, it is
  skipped. So a missing fact skips a policy only when it could change the outcome.
- The order is walked top first. In an "otherwise" chain a policy runs only when the
  ones before it didn't hit (skipped and out of scope count as didn't hit).
- When two policies that hit set one attribute, the higher value in its list wins,
  then the earlier in execution order.
- "Now" is passed in. Days, "today" and calendar arithmetic are in the engine's
  time zone; one engine for each time zone, and a definition's time_zone must be its.
- 2026.49.2 (architect 2026-49-59, section 2): a policy in a chain that doesn't
  compile stops the chain for an object that reaches it (the policies below it are
  skipped with no fact; a switch on the engine gives back 2026.49.1's behavior); an
  object that can't be judged comes back as {"key", "error"} and never raises; each
  result carries recheck_at, the earliest moment after now at which a date test of
  the definition would answer differently for the object (a fired retention period's
  end included); VERSION and TYPES_JUDGED are constants a worker reads.

How it is fast: entity keys are bits, so entity, family and category tests are one
AND; dates are prepared once per object as numbers and cut-offs once per batch; and
an entity index passes over every policy that can't be true without one of its
entities on an object that has none of them, without calling it. The explain walk
judges every policy and gives the same answer; a test keeps the two in step.

Never in a result, an explain or a message: a value found in a customer's data, a
path, a label, a date of an object, or a policy's name.
"""

from __future__ import annotations

import bisect
import calendar
import datetime as _dt
import json
import re
from typing import Any, Iterable

VERSION = "2026.49.2"
__version__ = VERSION
FORMAT_VERSION = 1

__all__ = [
    "VERSION", "__version__", "FACTS", "TYPES", "TYPES_BUILT", "TYPES_JUDGED", "PolicyEngine", "CompiledDefinition",
    "PreparedObject", "DefinitionError", "compile_definition", "fact_keys",
]

# ---------------------------------------------------------------------------
# The registered facts (format §3.1; the database's 07g seed). A fact only works
# if the engine evaluates it, so this list is what the engine can evaluate.
# "built" says whether this build's evaluators can judge it.
# ---------------------------------------------------------------------------

TYPES = ("sensitive_data", "data_quality", "retention", "ai_traffic")
TYPES_BUILT = ("sensitive_data", "retention")
TYPES_JUDGED = TYPES_BUILT      # what a worker carrying this build says it judges (its capabilities)

_SET = ("any_of", "all_of", "none_of", "at_least")
_CMP = ("eq", "ne", "lt", "le", "gt", "ge")
_ATTR = ("eq", "ne", "at_least", "not_evaluated")
_IN = ("any_of", "none_of")
_DATE = ("before", "after", "older_than", "newer_than")
_LABEL = ("is_missing", "eq", "ne", "lower_than")
_COLUMN = ("is_empty", "is_not_empty", "eq", "ne", "lt", "le", "gt", "ge", "between", "in", "not_in",
           "matches", "not_matches", "before", "after", "older_than", "newer_than")

_OBJ_TYPES = ("sensitive_data", "retention")


def _fact(level, types, scope, needs, ops, built):
    return {"level": level, "types": tuple(types), "scope": scope, "needs": needs, "operators": ops, "built": built}


FACTS: dict[str, dict] = {
    "entity":              _fact("object", ("sensitive_data", "retention", "ai_traffic"), False, None, _SET, True),
    "entity_family":       _fact("object", ("sensitive_data", "retention", "ai_traffic"), False, None, _SET, True),
    "entity_category":     _fact("object", ("sensitive_data", "retention", "ai_traffic"), False, None, _SET, True),
    "entity_values":       _fact("object", _OBJ_TYPES, False, "entity", _CMP, True),
    "attribute":           _fact("object", _OBJ_TYPES, False, "attribute", _ATTR, True),
    "location":            _fact("object", _OBJ_TYPES, True, None, _IN, True),
    "data_estate":         _fact("object", ("sensitive_data", "data_quality", "retention"), True, None, _IN, True),
    "data_source":         _fact("object", ("sensitive_data", "data_quality", "retention"), True, None, _IN, True),
    "data_source_country": _fact("object", _OBJ_TYPES, True, None, _IN, True),
    "object_kind":         _fact("object", _OBJ_TYPES, True, None, _IN, True),
    "created":             _fact("object", _OBJ_TYPES, False, None, _DATE, True),
    "last_changed":        _fact("object", _OBJ_TYPES, False, None, _DATE, True),
    "last_accessed":       _fact("object", _OBJ_TYPES, False, None, _DATE, True),
    "m365_label":          _fact("object", _OBJ_TYPES, False, None, _LABEL, True),
    "column":              _fact("row", ("data_quality",), False, "column", _COLUMN, False),
    "table":               _fact("row", ("data_quality",), True, None, _IN, False),
    "ai_service":          _fact("request", ("ai_traffic",), True, None, _IN, False),
    "client_network":      _fact("request", ("ai_traffic",), True, None, _IN, False),
    "client_kind":         _fact("request", ("ai_traffic",), True, None, ("eq",), False),
    "direction":           _fact("request", ("ai_traffic",), True, None, ("eq",), False),
    "who":                 _fact("request", ("ai_traffic",), True, None, _IN, False),
}

_DATE_FACTS = ("created", "last_changed", "last_accessed")
_TEXT_OPTIONS = {
    # fact: (default case, default trim)
    "location": ("ignore", False),
    "m365_label": ("ignore", True),
    "data_source_country": ("ignore", True),
    "object_kind": ("exact", False),
}
_PERIOD_UNITS = ("days", "weeks", "months", "years")
_KEEP_UNITS = ("days", "months", "years")
_POLICY_KEYS = ("v", "type", "name", "purpose", "reported_under", "applies_to", "when", "then", "schedule")
_TEST_KEYS = ("fact", "op", "value", "n", "attribute", "entity", "column", "options")
_SCHEDULE_KEYS = ("keep_for", "counted_from", "due_soon_days", "at_end")
_MAX_DEPTH = 6

_DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_OFFSET_SHORT = re.compile(r"([+-]\d{2})(\d{2})?$")


def fact_keys(level: str | None = None) -> list[str]:
    """The registered fact keys, in the database's order; one level's when asked."""
    return [k for k, f in FACTS.items() if level is None or f["level"] == level]


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class DefinitionError(ValueError):
    """The definition as a whole can't be compiled (not one policy of it): no order,
    a type this build doesn't judge, a shape that isn't a definition."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class _Bad(Exception):
    """One policy doesn't compile. Carries a code, a path and a message that holds no value."""

    def __init__(self, code: str, path: str, detail: str = ""):
        super().__init__(code)
        self.code = code
        self.path = path
        self.detail = detail

    def message(self) -> str:
        base = {
            "unknown_key": "{p} is not a key the policy format has",
            "missing": "{p} is missing",
            "wrong_type": "{p} is of the wrong type",
            "not_found": "{p} names something the definition doesn't hold",
            "operator_not_allowed": "The operator at {p} is not one its fact allows",
            "value_invalid": "The value at {p} is not valid",
            "action_not_allowed": "The action at {p} is not allowed for this type",
            "limit": "{p} is over the limit",
            "not_built": "{p} names a fact this build can't evaluate",
        }.get(self.code, "{p} can't be compiled")
        text = base.format(p=self.path or "the policy")
        if self.detail:
            text += ": " + self.detail
        return text[:2000]


# outcomes of one policy on one object
_NOT_REACHED, HIT, NO_HIT, OUT_OF_SCOPE, PASSED_OVER, SKIPPED = 0, 1, 2, 3, 4, 5

_MISSING = object()        # a fact key that wasn't given at all
_INF = float("inf")
_SKIPPED_SCHEDULE = ("schedule",)   # hit, but the date its retention period counts from isn't there
_STATE_NONE = {"state": "none", "value": None, "policy_id": None}
_STATE_NOT_EVALUATED = {"state": "not_evaluated", "value": None, "policy_id": None}
_EMPTY: tuple = ()
_NOT_EVALUATED = None      # an attribute's state when nothing has decided it
_NONE_STATE = "none"       # an attribute's state when policies ran and none set it


# ---------------------------------------------------------------------------
# Dates
# ---------------------------------------------------------------------------

def _as_datetime(v: Any, tz: _dt.tzinfo) -> _dt.datetime | None:
    """A value as an aware datetime: a date alone is its first moment in tz; a time
    without an offset is read in tz. None when it can't be read."""
    if v is None:
        return None
    if isinstance(v, _dt.datetime):
        dt = v
    elif isinstance(v, _dt.date):
        return _dt.datetime(v.year, v.month, v.day, tzinfo=tz)
    elif isinstance(v, str):
        s = v.strip()
        if not s:
            return None
        if _DATE_ONLY.match(s):
            try:
                d = _dt.date.fromisoformat(s)
            except ValueError:
                return None
            return _dt.datetime(d.year, d.month, d.day, tzinfo=tz)
        try:
            dt = _dt.datetime.fromisoformat(s)
        except ValueError:
            dt = _parse_iso_loose(s)
            if dt is None:
                return None
    else:
        return None
    if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
        dt = dt.replace(tzinfo=tz)
    return dt


def _parse_iso_loose(s: str) -> _dt.datetime | None:
    """ISO forms older Pythons don't read: a final Z, an offset of hours only or without
    its colon, fractions of a second other than 3 or 6 digits."""
    t = s.replace(" ", "T", 1)
    if t[-1:] in ("Z", "z"):
        t = t[:-1] + "+00:00"
    m = _OFFSET_SHORT.search(t)
    if m and "T" in t and len(t) - m.start() in (3, 5) and t[m.start() - 1].isdigit():
        t = t[:m.start()] + m.group(1) + ":" + (m.group(2) or "00")
    t = re.sub(r"\.(\d+)", lambda mm: "." + (mm.group(1) + "000000")[:6], t)
    try:
        return _dt.datetime.fromisoformat(t)
    except ValueError:
        return None


_DAYS_IN_MONTH = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def _days_in_month(y: int, m: int) -> int:
    if m == 2 and (y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)):
        return 29
    return _DAYS_IN_MONTH[m - 1]


def _add_months(d: _dt.datetime, months: int) -> _dt.datetime:
    y, m0 = divmod(d.month - 1 + months, 12)
    y += d.year
    m = m0 + 1
    day = d.day
    if day > 28:
        day = min(day, _days_in_month(y, m))
    return d.replace(year=y, month=m, day=day)


def _shift(wall: _dt.datetime, n: int, unit: str, sign: int) -> _dt.datetime:
    """Calendar arithmetic on a wall-clock time: years and months keep the day of the
    month (a day the month doesn't have becomes its last); weeks and days move the calendar."""
    if unit == "years":
        return _add_months(wall, sign * 12 * n)
    if unit == "months":
        return _add_months(wall, sign * n)
    if unit == "weeks":
        return wall + _dt.timedelta(weeks=sign * n)
    return wall + _dt.timedelta(days=sign * n)


def _wall_to_epoch(wall: _dt.datetime, tz: _dt.tzinfo) -> float:
    return wall.replace(tzinfo=tz).timestamp()


def _aware(now: Any) -> _dt.datetime:
    """"Now" as an aware datetime. It must carry its offset: a naive time would be read
    differently by different machines."""
    if isinstance(now, _dt.datetime):
        if now.tzinfo is None or now.tzinfo.utcoffset(now) is None:
            raise ValueError("now must be an aware datetime")
        return now
    if isinstance(now, str):
        s = now.strip()
        if _DATE_ONLY.match(s):
            raise ValueError("now must be a time with its offset, not a date")
        try:
            dt = _dt.datetime.fromisoformat(s)
        except ValueError:
            dt = _parse_iso_loose(s)
        if dt is None or dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
            raise ValueError("now must carry its offset")
        return dt
    raise TypeError("now must be an aware datetime or an ISO time with its offset")


class _Now:
    """What a batch is judged against: "now" and the cut-offs worked out from it once."""

    __slots__ = ("epoch", "today", "wall", "cut", "iso")

    def __init__(self, now: Any, tz: _dt.tzinfo, periods: Iterable[tuple[int, str]]):
        dt = _aware(now)
        local = dt.astimezone(tz)
        self.epoch = dt.timestamp()
        self.today = local.toordinal()
        self.wall = local.replace(tzinfo=None)
        self.iso = local.isoformat()
        self.cut = {}
        for (n, unit) in periods:
            try:
                self.cut[(n, unit)] = _wall_to_epoch(_shift(self.wall, n, unit, -1), tz)
            except (OverflowError, ValueError):
                self.cut[(n, unit)] = float("-inf")


# ---------------------------------------------------------------------------
# Paths and text
# ---------------------------------------------------------------------------

def _norm_path(s: str) -> str:
    s = s.replace("\\", "/")
    while "//" in s:
        s = s.replace("//", "/")
    if len(s) > 1 and s.endswith("/"):
        s = s[:-1]
    return s


def _norm_text(s: str, case: str, trim: bool) -> str:
    if trim:
        s = s.strip()
    if case == "ignore":
        s = s.casefold()
    return s


# ---------------------------------------------------------------------------
# One object, prepared
# ---------------------------------------------------------------------------

class PreparedObject:
    """One object's facts, turned once into what the tests compare. The same prepared
    object can be judged for every program that holds it (pass that program's estates
    to evaluate when they differ)."""

    __slots__ = ("key", "raw", "regv", "emask", "ents", "counts", "loc", "loc_exact", "estates", "src",
                 "country", "country_exact", "kind", "dt", "m365", "m365_raw")

    def __init__(self):
        self.regv = -1


def _prepare(engine: "PolicyEngine", facts: dict) -> PreparedObject:
    if not isinstance(facts, dict):
        raise TypeError("an object's facts are a dictionary")
    o = PreparedObject()
    o.key = facts.get("key")
    o.raw = facts
    # entities: {key: number of different values}, or a list of keys (counts not known)
    e = facts.get("entities")
    if isinstance(e, dict):
        o.ents = tuple(e.keys())
        o.counts = e
    elif isinstance(e, (list, tuple, set, frozenset)):
        o.ents = tuple(e)
        o.counts = {k: None for k in o.ents}
    else:
        o.ents = None
        o.counts = None
    loc = facts.get("location")
    if isinstance(loc, str) and loc:
        n = _norm_path(loc)
        o.loc_exact = n
        o.loc = n.casefold()
    else:
        o.loc_exact = o.loc = None
    est = facts.get("data_estates")
    o.estates = frozenset(est) if isinstance(est, (list, tuple, set, frozenset)) else None
    src = facts.get("data_source")
    o.src = src if isinstance(src, int) and not isinstance(src, bool) else None
    c = facts.get("data_source_country")
    if isinstance(c, str) and c.strip():
        o.country_exact = c
        o.country = c.strip().casefold()
    else:
        o.country_exact = o.country = None
    k = facts.get("object_kind")
    o.kind = k if isinstance(k, str) and k else None
    if "m365_label" not in facts:
        o.m365 = o.m365_raw = _MISSING
    else:
        lab = facts.get("m365_label")
        if isinstance(lab, str) and lab.strip():
            o.m365_raw = lab
            o.m365 = lab.strip().casefold()
        else:
            o.m365 = o.m365_raw = None
    _refresh(engine, o)
    return o


def _refresh(engine: "PolicyEngine", o: PreparedObject) -> None:
    """What depends on the engine's numbering: the entity bits and the dates its policies test."""
    if o.ents is None:
        o.emask = None
    else:
        bits = engine._bits
        m = 0
        for k in o.ents:
            b = bits.get(k)
            if b is not None:
                m |= b
        o.emask = m
    tz = engine.tz
    o.dt = {}
    for f in engine._date_facts:
        d = _as_datetime(o.raw.get(f), tz)
        o.dt[f] = None if d is None else (d.timestamp(), d.astimezone(tz).toordinal())
    o.regv = engine._regv


# ---------------------------------------------------------------------------
# The engine
# ---------------------------------------------------------------------------

class PolicyEngine:
    """Holds what all its compiled definitions share: one numbering of entity keys,
    the date facts any of them tests, and the installation's time zone.

    One engine for each time zone: a definition whose time_zone isn't the engine's is
    refused (time_zone_mismatch), and the caller compiles it with an engine of that zone.
    The library reads no file, so the caller builds the tzinfo (zoneinfo.ZoneInfo).

    chain_stops_at_broken: a policy in an "otherwise" chain that doesn't compile stops the
    chain for an object that reaches it (architect 2026-49-59, section 2.2). False gives
    2026.49.1's behavior: the policy is left out and the chain goes on past it.
    recheck: work out recheck_at on each result (section 2.4)."""

    def __init__(self, tz: _dt.tzinfo | None = None, time_zone: str | None = None,
                 chain_stops_at_broken: bool = True, recheck: bool = True):
        self.tz = tz or _dt.timezone.utc
        if time_zone is None:
            time_zone = getattr(self.tz, "key", None) or ("UTC" if tz is None or self.tz is _dt.timezone.utc else str(self.tz))
        self.time_zone = time_zone
        self.chain_stops_at_broken = chain_stops_at_broken
        self.recheck = recheck
        self._bits: dict[str, int] = {}
        self._date_facts: list[str] = []
        self._regv = 0

    def _bit(self, key: str) -> int:
        b = self._bits.get(key)
        if b is None:
            b = 1 << len(self._bits)
            self._bits[key] = b
            self._regv += 1
        return b

    def _mask(self, keys: Iterable[str]) -> int:
        m = 0
        for k in keys:
            m |= self._bit(k)
        return m

    def _use_date(self, fact: str) -> None:
        if fact not in self._date_facts:
            self._date_facts.append(fact)
            self._regv += 1

    def compile(self, definition: dict) -> "CompiledDefinition":
        return CompiledDefinition(self, definition)

    def prepare(self, facts: dict) -> PreparedObject:
        return _prepare(self, facts)


def compile_definition(definition: dict, tz: _dt.tzinfo | None = None, **engine_options) -> "CompiledDefinition":
    """A definition compiled by an engine of its own."""
    return PolicyEngine(tz, **engine_options).compile(definition)


# ---------------------------------------------------------------------------
# Compiling conditions. Each node compiles to two functions of (object, state):
#   fast(o, st)          -> True | False | None   (None: not known, a fact wasn't there)
#   expl(o, st, rec)     -> (value, witness paths), recording each test reached in rec
# ---------------------------------------------------------------------------

class _PolicyCtx:
    """What compiling one policy needs and gathers."""

    def __init__(self, cd: "CompiledDefinition", policy_type: str):
        self.cd = cd
        self.type = policy_type
        self.facts_by_path: dict[str, str] = {}
        self.attr_refs: dict[str, list] = {}     # attribute tested -> [prev setters], filled after the order
        self.periods: set = set()
        self.triggers: set = set()               # date tests whose answer moves with time: (fact, kind, period)


def _need_list(v, path, allow_empty=False):
    if not isinstance(v, list):
        raise _Bad("wrong_type" if v is not None else "missing", path)
    if not v and not allow_empty:
        raise _Bad("missing", path)
    if len(v) > 1000:
        raise _Bad("limit", path)
    return v


def _need_str_items(v, path):
    for i, x in enumerate(v):
        if not isinstance(x, str) or not x:
            raise _Bad("wrong_type", f"{path}[{i}]")
    return v


def _need_int_items(v, path):
    for i, x in enumerate(v):
        if not isinstance(x, int) or isinstance(x, bool):
            raise _Bad("wrong_type", f"{path}[{i}]")
    return v


def _compile_cond(ctx: _PolicyCtx, node: Any, path: str, scope_only: bool, depth: int):
    if not isinstance(node, dict):
        raise _Bad("wrong_type", path)
    groups = [g for g in ("all", "any", "not") if g in node]
    if groups:
        if depth >= _MAX_DEPTH:
            raise _Bad("limit", path, "groups go too deep")
        if len(groups) > 1 or len(node) > 1:
            extra = next(k for k in node if k != groups[0])
            raise _Bad("unknown_key", f"{path}.{extra}")
        g = groups[0]
        if g == "not":
            f, e = _compile_cond(ctx, node["not"], f"{path}.not", scope_only, depth + 1)
            return _not(f, e)
        items = node[g]
        if not isinstance(items, list):
            raise _Bad("wrong_type", f"{path}.{g}")
        if not items:
            raise _Bad("missing", f"{path}.{g}")
        parts = [_compile_cond(ctx, x, f"{path}.{g}[{i}]", scope_only, depth + 1) for i, x in enumerate(items)]
        if len(parts) == 1:
            return parts[0]
        return _all(parts) if g == "all" else _any(parts)
    return _compile_test(ctx, node, path, scope_only)


def _all(parts):
    fs = tuple(p[0] for p in parts)
    es = tuple(p[1] for p in parts)

    def fast(o, st):
        unk = False
        for f in fs:
            r = f(o, st)
            if r is False:
                return False
            if r is None:
                unk = True
        return None if unk else True

    def expl(o, st, rec):
        unk, yes = [], []
        for e in es:
            r, w = e(o, st, rec)
            if r is False:
                return False, w
            (unk if r is None else yes).extend(w)
        return (None, tuple(unk)) if unk else (True, tuple(yes))
    return fast, expl


def _any(parts):
    fs = tuple(p[0] for p in parts)
    es = tuple(p[1] for p in parts)

    def fast(o, st):
        unk = False
        for f in fs:
            r = f(o, st)
            if r is True:
                return True
            if r is None:
                unk = True
        return None if unk else False

    def expl(o, st, rec):
        unk, no = [], []
        for e in es:
            r, w = e(o, st, rec)
            if r is True:
                return True, w
            (unk if r is None else no).extend(w)
        return (None, tuple(unk)) if unk else (False, tuple(no))
    return fast, expl


def _not(f, e):
    def fast(o, st):
        r = f(o, st)
        return None if r is None else not r

    def expl(o, st, rec):
        r, w = e(o, st, rec)
        return (None if r is None else not r), w
    return fast, expl


def _with_path(fast, path):
    def expl(o, st, rec):
        r = fast(o, st)
        rec[path] = r
        return r, (path,)
    return fast, expl


def _compile_test(ctx: _PolicyCtx, t: dict, path: str, scope_only: bool):
    for k in t:
        if k not in _TEST_KEYS:
            raise _Bad("unknown_key", f"{path}.{k}")
    fact = t.get("fact")
    if not isinstance(fact, str):
        raise _Bad("wrong_type" if "fact" in t else "missing", f"{path}.fact")
    spec = FACTS.get(fact)
    if spec is None:
        raise _Bad("not_found", f"{path}.fact", "the fact isn't registered")
    if ctx.type not in spec["types"] or (scope_only and not spec["scope"]):
        raise _Bad("value_invalid", f"{path}.fact",
                   "the fact isn't one applies_to takes" if scope_only and ctx.type in spec["types"]
                   else "the fact isn't allowed for this type")
    if not spec["built"] or spec["level"] != "object":
        raise _Bad("not_built", f"{path}.fact")
    op = t.get("op")
    if not isinstance(op, str):
        raise _Bad("wrong_type" if "op" in t else "missing", f"{path}.op")
    if op not in spec["operators"]:
        raise _Bad("operator_not_allowed", f"{path}.op")
    opts = t.get("options")
    case = trim = None
    if opts is not None:
        if not isinstance(opts, dict):
            raise _Bad("wrong_type", f"{path}.options")
        if fact not in _TEXT_OPTIONS:
            raise _Bad("value_invalid", f"{path}.options", "this fact takes no options")
        for k, v in opts.items():
            if k == "case":
                if v not in ("ignore", "exact"):
                    raise _Bad("value_invalid", f"{path}.options.case")
                case = v
            elif k == "trim":
                if not isinstance(v, bool):
                    raise _Bad("wrong_type", f"{path}.options.trim")
                trim = v
            else:
                raise _Bad("unknown_key", f"{path}.options.{k}")
    if fact in _TEXT_OPTIONS:
        dc, dtm = _TEXT_OPTIONS[fact]
        case = case or dc
        trim = dtm if trim is None else trim
    for k in ("n", "attribute", "entity", "column"):
        if k in t and not ((k == "n" and op == "at_least" and fact in ("entity", "entity_family", "entity_category"))
                           or (k == spec["needs"])):
            raise _Bad("unknown_key", f"{path}.{k}")
    ctx.facts_by_path[path] = fact
    builder = _TEST_BUILDERS[fact]
    fast = builder(ctx, fact, op, t, path, case, trim)
    return _with_path(fast, path)


# --- entity, entity_family, entity_category -------------------------------

def _count_n(t, path, keys_len):
    n = t.get("n")
    if n is None:
        raise _Bad("missing", f"{path}.n")
    if not isinstance(n, int) or isinstance(n, bool):
        raise _Bad("wrong_type", f"{path}.n")
    if n < 1:
        raise _Bad("value_invalid", f"{path}.n", "n is below 1")
    if n > keys_len:
        raise _Bad("value_invalid", f"{path}.n", "n is above the number of different keys listed, so it could never be true")
    return n


def _build_entity(ctx, fact, op, t, path, case, trim):
    vals = _need_str_items(_need_list(t.get("value"), f"{path}.value"), f"{path}.value")
    keys = list(dict.fromkeys(vals))
    eng = ctx.cd.engine
    mask = eng._mask(keys)
    if op == "any_of":
        return lambda o, st: None if o.emask is None else (o.emask & mask) != 0
    if op == "none_of":
        return lambda o, st: None if o.emask is None else (o.emask & mask) == 0
    if op == "all_of":
        return lambda o, st: None if o.emask is None else (o.emask & mask) == mask
    n = _count_n(t, path, len(keys))
    return lambda o, st: None if o.emask is None else (o.emask & mask).bit_count() >= n


def _group_masks(ctx, fact, keys, path):
    if fact == "entity_family":
        fams = ctx.cd.families
        out = []
        for i, k in enumerate(keys):
            if k not in fams:
                raise _Bad("not_found", f"{path}[{i}]", "the family isn't in the definition's families")
            out.append(fams[k])
        return out
    cats = ctx.cd.categories
    return [cats.get(k.casefold(), 0) for k in keys]


def _build_group(ctx, fact, op, t, path, case, trim):
    vals = _need_str_items(_need_list(t.get("value"), f"{path}.value"), f"{path}.value")
    if fact == "entity_category":
        keys = list(dict.fromkeys(v.casefold() for v in vals))
    else:
        keys = list(dict.fromkeys(vals))
    masks = tuple(_group_masks(ctx, fact, keys, f"{path}.value"))
    union = 0
    for m in masks:
        union |= m
    if op == "any_of":
        return lambda o, st: None if o.emask is None else (o.emask & union) != 0
    if op == "none_of":
        return lambda o, st: None if o.emask is None else (o.emask & union) == 0
    if op == "all_of":
        def all_of(o, st):
            m = o.emask
            if m is None:
                return None
            for fm in masks:
                if not m & fm:
                    return False
            return True
        return all_of
    n = _count_n(t, path, len(keys))

    def at_least(o, st):
        m = o.emask
        if m is None:
            return None
        c = 0
        for fm in masks:
            if m & fm:
                c += 1
                if c >= n:
                    return True
        return False
    return at_least


# --- entity_values ------------------------------------------------------------

_CMP_FN = {
    "eq": lambda a, b: a == b, "ne": lambda a, b: a != b, "lt": lambda a, b: a < b,
    "le": lambda a, b: a <= b, "gt": lambda a, b: a > b, "ge": lambda a, b: a >= b,
}


def _build_entity_values(ctx, fact, op, t, path, case, trim):
    ent = t.get("entity")
    if ent is None:
        raise _Bad("missing", f"{path}.entity")
    if not isinstance(ent, str) or not ent:
        raise _Bad("wrong_type", f"{path}.entity")
    v = t.get("value")
    if v is None:
        raise _Bad("missing", f"{path}.value")
    if not isinstance(v, (int, float)) or isinstance(v, bool):
        raise _Bad("wrong_type", f"{path}.value")
    cmp = _CMP_FN[op]

    def test(o, st):
        c = o.counts
        if c is None:
            return None
        n = c.get(ent, 0)
        if n is None or isinstance(n, bool) or not isinstance(n, (int, float)):
            return None
        return cmp(n, v)
    return test


# --- attribute ------------------------------------------------------------------

def _attr_state(st, attr, prev):
    """('set', rank) tuple, _NONE_STATE or _NOT_EVALUATED, as the attribute stands when tested."""
    s = st.attrs.get(attr)
    if s is not None:
        return s
    if not prev:
        return _NOT_EVALUATED
    oc = st.outcome
    for i in prev:
        if oc[i] == SKIPPED or oc[i] == _NOT_REACHED:
            return _NOT_EVALUATED
    return _NONE_STATE


def _build_attribute(ctx, fact, op, t, path, case, trim):
    attr = t.get("attribute")
    if attr is None:
        raise _Bad("missing", f"{path}.attribute")
    if not isinstance(attr, str):
        raise _Bad("wrong_type", f"{path}.attribute")
    ranks = ctx.cd.ranks.get(attr)
    if ranks is None:
        raise _Bad("not_found", f"{path}.attribute", "the attribute isn't in the program's lists")
    ref = ctx.attr_refs.setdefault(attr, [()])
    if op == "not_evaluated":
        if t.get("value") is not None:
            raise _Bad("value_invalid", f"{path}.value", "not_evaluated takes no value")
        return lambda o, st: _attr_state(st, attr, ref[0]) is _NOT_EVALUATED
    v = t.get("value")
    if v is None:
        raise _Bad("missing", f"{path}.value")
    if not isinstance(v, str):
        raise _Bad("wrong_type", f"{path}.value")
    if v not in ranks:
        raise _Bad("not_found", f"{path}.value", "the value isn't in the attribute's list")
    rv = ranks[v]

    def test(o, st):
        s = _attr_state(st, attr, ref[0])
        if s is _NOT_EVALUATED:
            return None
        if s is _NONE_STATE:
            return op == "ne"
        if op == "eq":
            return s[1] == v
        if op == "ne":
            return s[1] != v
        return s[0] <= rv          # at_least: as high as v or higher (1 is the highest)
    return test


# --- location, data_estate, data_source, data_source_country, object_kind ---------

def _build_location(ctx, fact, op, t, path, case, trim):
    vals = _need_str_items(_need_list(t.get("value"), f"{path}.value"), f"{path}.value")
    exact, prefixes, everything = set(), [], False
    for i, raw in enumerate(vals):
        s = raw.strip() if trim else raw
        star = s.find("*")
        if star != -1 and star != len(s) - 1:
            raise _Bad("value_invalid", f"{path}.value[{i}]", "* may only end a path")
        if s == "*":
            everything = True
            continue
        if star == len(s) - 1:
            p = s[:-1].replace("\\", "/")
            while "//" in p:
                p = p.replace("//", "/")
            prefixes.append(p.casefold() if case == "ignore" else p)
        else:
            n = _norm_path(s)
            exact.add(n.casefold() if case == "ignore" else n)
    exact = frozenset(exact)
    prefixes = tuple(prefixes)
    fold = case == "ignore"

    def match(o):
        p = o.loc if fold else o.loc_exact
        if p is None:
            return None
        if trim:
            p = p.strip()
        return everything or p in exact or (bool(prefixes) and p.startswith(prefixes))
    if op == "any_of":
        return lambda o, st: match(o)

    def none_of(o, st):
        r = match(o)
        return None if r is None else not r
    return none_of


def _build_estate(ctx, fact, op, t, path, case, trim):
    vals = frozenset(_need_int_items(_need_list(t.get("value"), f"{path}.value"), f"{path}.value"))
    if op == "any_of":
        return lambda o, st: None if st.estates is None else not st.estates.isdisjoint(vals)
    return lambda o, st: None if st.estates is None else st.estates.isdisjoint(vals)


def _build_source(ctx, fact, op, t, path, case, trim):
    vals = frozenset(_need_int_items(_need_list(t.get("value"), f"{path}.value"), f"{path}.value"))
    if op == "any_of":
        return lambda o, st: None if o.src is None else o.src in vals
    return lambda o, st: None if o.src is None else o.src not in vals


def _build_country(ctx, fact, op, t, path, case, trim):
    vals = frozenset(_norm_text(x, case, trim) for x in
                     _need_str_items(_need_list(t.get("value"), f"{path}.value"), f"{path}.value"))
    plain = case == "ignore" and trim
    negate = op == "none_of"

    def test(o, st):
        if plain:
            c = o.country
        else:
            c = None if o.country_exact is None else _norm_text(o.country_exact, case, trim)
        if c is None:
            return None
        return (c not in vals) if negate else (c in vals)
    return test


def _build_kind(ctx, fact, op, t, path, case, trim):
    vals = frozenset(_norm_text(x, case, trim) for x in
                     _need_str_items(_need_list(t.get("value"), f"{path}.value"), f"{path}.value"))
    plain = case == "exact" and not trim
    negate = op == "none_of"

    def test(o, st):
        k = o.kind
        if k is None:
            return None
        if not plain:
            k = _norm_text(k, case, trim)
        return (k not in vals) if negate else (k in vals)
    return test


# --- created, last_changed, last_accessed ------------------------------------------

def _parse_date_value(v, path, tz):
    """('period', (n, unit)) | ('today', None) | ('day', ordinal) | ('instant', epoch)."""
    if isinstance(v, dict):
        if set(v.keys()) != {"n", "unit"}:
            raise _Bad("value_invalid", path, "a period is {n, unit} and nothing more")
        n, unit = v.get("n"), v.get("unit")
        if not isinstance(n, int) or isinstance(n, bool) or n < 1:
            raise _Bad("value_invalid", f"{path}.n", "n is a whole number from 1")
        if unit not in _PERIOD_UNITS:
            raise _Bad("value_invalid", f"{path}.unit", "the unit is days, weeks, months or years")
        return "period", (n, unit)
    if isinstance(v, str):
        s = v.strip()
        if s == "today":
            return "today", None
        if _DATE_ONLY.match(s):
            try:
                return "day", _dt.date.fromisoformat(s).toordinal()
            except ValueError:
                raise _Bad("value_invalid", path, "not a date")
        d = _as_datetime(s, tz)
        if d is None:
            raise _Bad("value_invalid", path, "not a date, a time, today or a period")
        return "instant", d.timestamp()
    if v is None:
        raise _Bad("missing", path)
    raise _Bad("wrong_type", path)


def _build_date(ctx, fact, op, t, path, case, trim):
    kind, val = _parse_date_value(t.get("value"), f"{path}.value", ctx.cd.engine.tz)
    ctx.cd.engine._use_date(fact)
    earlier = op in ("before", "older_than")
    if kind == "period":
        ctx.periods.add(val)
        ctx.triggers.add((fact, "older" if earlier else "newer", val))
        key = val
        if earlier:
            def t_(o, st):
                d = o.dt.get(fact)
                return None if d is None else d[0] < st.now.cut[key]
        else:
            def t_(o, st):
                d = o.dt.get(fact)
                return None if d is None else d[0] > st.now.cut[key]
        return t_
    if kind == "today":
        ctx.triggers.add((fact, "before_today" if earlier else "after_today", None))
        if earlier:
            def t_(o, st):
                d = o.dt.get(fact)
                return None if d is None else d[1] < st.now.today
        else:
            def t_(o, st):
                d = o.dt.get(fact)
                return None if d is None else d[1] > st.now.today
        return t_
    idx = 1 if kind == "day" else 0      # a day compares calendar days; a time compares instants
    if earlier:
        def t_(o, st):
            d = o.dt.get(fact)
            return None if d is None else d[idx] < val
    else:
        def t_(o, st):
            d = o.dt.get(fact)
            return None if d is None else d[idx] > val
    return t_


# --- m365_label ------------------------------------------------------------------

def _label_ranks(cd: "CompiledDefinition", attr: str) -> dict:
    """A Microsoft 365 label's place in one attribute's list: by a value's key or name,
    regardless of case, then the definition's own m365_labels for that list."""
    cached = cd._label_rank_cache.get(attr)
    if cached is not None:
        return cached
    out = {}
    lst = cd.lists.get(attr)
    if lst is not None:
        for i, val in enumerate(lst.get("values") or (), start=1):
            if isinstance(val, dict):
                for s in (val.get("key"), val.get("name")):
                    if isinstance(s, str) and s.strip():
                        out.setdefault(s.strip().casefold(), i)
        extra = cd.m365_labels.get(attr) if isinstance(cd.m365_labels, dict) else None
        if isinstance(extra, dict):
            ranks = cd.ranks.get(attr, {})
            for label, vkey in extra.items():
                if isinstance(label, str) and vkey in ranks:
                    out[label.strip().casefold()] = ranks[vkey]
    cd._label_rank_cache[attr] = out
    return out


def _build_m365(ctx, fact, op, t, path, case, trim):
    if op == "is_missing":
        if t.get("value") is not None:
            raise _Bad("value_invalid", f"{path}.value", "is_missing takes no value")

        def is_missing(o, st):
            lab = o.m365
            if lab is _MISSING:
                return None
            return lab is None
        return is_missing

    def label_of(o):
        lab = o.m365
        if lab is _MISSING or lab is None:
            return None
        if case == "ignore" and trim:
            return lab
        return _norm_text(o.m365_raw, case, trim)

    v = t.get("value")
    if v is None:
        raise _Bad("missing", f"{path}.value")
    if op in ("eq", "ne"):
        if not isinstance(v, str) or not v.strip():
            raise _Bad("wrong_type", f"{path}.value")
        want = _norm_text(v, case, trim)
        if op == "eq":
            return lambda o, st: (lambda x: None if x is None else x == want)(label_of(o))
        return lambda o, st: (lambda x: None if x is None else x != want)(label_of(o))
    # lower_than: a label, or {"attribute": key}
    if isinstance(v, dict):
        if set(v.keys()) != {"attribute"} or not isinstance(v.get("attribute"), str):
            raise _Bad("value_invalid", f"{path}.value", "a reference is {attribute: key}")
        attr = v["attribute"]
        if attr not in ctx.cd.ranks:
            raise _Bad("not_found", f"{path}.value.attribute", "the attribute isn't in the program's lists")
        lr = _label_ranks(ctx.cd, attr)
        ref = ctx.attr_refs.setdefault(attr, [()])

        def lower_than_attr(o, st):
            s = _attr_state(st, attr, ref[0])
            if s is _NOT_EVALUATED:
                return None
            if s is _NONE_STATE:
                return False
            lab = o.m365
            if lab is _MISSING or lab is None:
                return None
            r = lr.get(lab)
            if r is None:
                return None
            return r > s[0]
        return lower_than_attr
    if not isinstance(v, str) or not v.strip():
        raise _Bad("wrong_type", f"{path}.value")
    lr = _label_ranks(ctx.cd, "sensitivity")
    target = lr.get(v.strip().casefold())
    if target is None:
        raise _Bad("value_invalid", f"{path}.value", "the label can't be placed in the sensitivity list")

    def lower_than(o, st):
        lab = o.m365
        if lab is _MISSING or lab is None:
            return None
        r = lr.get(lab)
        if r is None:
            return None
        return r > target
    return lower_than


def _guard(cd: "CompiledDefinition", node: Any) -> int | None:
    """A mask of entity bits such that, on an object whose entities are known and include none of
    them, the condition is certainly false; None when there is no such mask. It lets an evaluation
    pass over most entity policies without calling them. Worked out on a condition that compiled."""
    if node is None:
        return None
    if "all" in node:
        for c in node["all"]:
            g = _guard(cd, c)
            if g is not None:
                return g
        return None
    if "any" in node:
        out = 0
        for c in node["any"]:
            g = _guard(cd, c)
            if g is None:
                return None
            out |= g
        return out
    if "not" in node:
        return None
    fact, op = node.get("fact"), node.get("op")
    if fact == "entity" and op in ("any_of", "all_of", "at_least"):
        return cd.engine._mask(dict.fromkeys(node["value"]))
    if fact in ("entity_family", "entity_category") and op in ("any_of", "all_of", "at_least"):
        if fact == "entity_family":
            masks = [cd.families[k] for k in node["value"]]
        else:
            masks = [cd.categories.get(k.casefold(), 0) for k in node["value"]]
        out = 0
        for m in masks:
            out |= m
        return out
    if fact == "entity_values" and not _CMP_FN[op](0, node["value"]):
        return cd.engine._bit(node["entity"])
    return None


_TEST_BUILDERS = {
    "entity": _build_entity,
    "entity_family": _build_group,
    "entity_category": _build_group,
    "entity_values": _build_entity_values,
    "attribute": _build_attribute,
    "location": _build_location,
    "data_estate": _build_estate,
    "data_source": _build_source,
    "data_source_country": _build_country,
    "object_kind": _build_kind,
    "created": _build_date,
    "last_changed": _build_date,
    "last_accessed": _build_date,
    "m365_label": _build_m365,
}


# ---------------------------------------------------------------------------
# A compiled policy and a compiled definition
# ---------------------------------------------------------------------------

class _Policy:
    __slots__ = ("id", "version", "i", "pos", "applies", "applies_x", "when", "when_x", "then", "sets",
                 "schedule", "facts_by_path", "attr_refs", "tests_attrs", "periods", "fired_entry", "guard",
                 "behind", "triggers")


class _Schedule:
    __slots__ = ("keep_n", "keep_unit", "counted_from", "due_soon_days", "at_end")


class _State:
    __slots__ = ("now", "attrs", "outcome", "estates")


class CompiledDefinition:
    """A program's policies of one type, compiled. Evaluate objects against it."""

    def __init__(self, engine: PolicyEngine, definition: dict):
        if isinstance(definition, str):
            definition = json.loads(definition)
        if not isinstance(definition, dict):
            raise DefinitionError("definition_invalid", "A definition is an object")
        self.engine = engine
        ptype = definition.get("type")
        if ptype not in TYPES:
            raise DefinitionError("type_invalid", "The definition's type is not one of the four")
        if ptype not in TYPES_BUILT:
            raise DefinitionError("type_not_built", "This build judges sensitive_data and retention only")
        self.type = ptype
        tzname = definition.get("time_zone") or "UTC"
        if tzname != engine.time_zone:
            raise DefinitionError("time_zone_mismatch", "The definition's time zone isn't the engine's: compile it with an "
                                  "engine of that time zone")
        self.time_zone = tzname
        self.program_id = definition.get("program_id")
        self.order_version = definition.get("order_version")
        self.stamp = definition.get("stamp")
        self.library_version = __version__

        # the lists: each attribute's values, ranked from 1 (the highest)
        lists_doc = definition.get("lists") or {}
        if isinstance(lists_doc, str):
            lists_doc = json.loads(lists_doc)
        self.lists: dict[str, dict] = {}
        self.ranks: dict[str, dict[str, int]] = {}
        for a in (lists_doc.get("attributes") or []) if isinstance(lists_doc, dict) else []:
            if isinstance(a, dict) and isinstance(a.get("key"), str):
                self.lists[a["key"]] = a
                self.ranks[a["key"]] = {v["key"]: i for i, v in enumerate(a.get("values") or [], start=1)
                                        if isinstance(v, dict) and isinstance(v.get("key"), str)}
        self.m365_labels = definition.get("m365_labels") or {}
        self._label_rank_cache: dict[str, dict] = {}

        # actions allowed for this type (the definition lists those whose types hold it)
        self.actions = set()
        for a in definition.get("actions") or []:
            if isinstance(a, dict) and isinstance(a.get("key"), str):
                self.actions.add(a["key"])
            elif isinstance(a, str):
                self.actions.add(a)

        # families and categories as masks of entity bits
        self.families: dict[str, int] = {}
        for k, ents in (definition.get("families") or {}).items():
            self.families[k] = engine._mask(e for e in (ents or []) if isinstance(e, str))
        self.categories: dict[str, int] = {}
        for k, ents in (definition.get("categories") or {}).items():
            if isinstance(k, str):
                ck = k.casefold()
                self.categories[ck] = self.categories.get(ck, 0) | engine._mask(e for e in (ents or []) if isinstance(e, str))

        # the order
        order_doc = definition.get("order")
        if isinstance(order_doc, str):
            order_doc = json.loads(order_doc)
        entries = order_doc.get("order") if isinstance(order_doc, dict) else order_doc
        if not isinstance(entries, list):
            raise DefinitionError("order_invalid", "The definition has no order")
        chains_ids: list[list[int]] = []
        seen: set[int] = set()
        repeated: list[int] = []
        for i, en in enumerate(entries):
            if not isinstance(en, dict) or not isinstance(en.get("policy"), int):
                raise DefinitionError("order_invalid", f"Entry {i} of the order names no policy")
            chain = [en["policy"]] + list(en.get("otherwise") or [])
            ids = []
            for pid in chain:
                if not isinstance(pid, int) or isinstance(pid, bool):
                    raise DefinitionError("order_invalid", f"Entry {i} of the order names a policy by something other than its id")
                if pid in seen:
                    repeated.append(pid)
                    continue
                seen.add(pid)
                ids.append(pid)
            chains_ids.append(ids)

        # the policies
        compiled: dict[int, _Policy] = {}
        not_compiled = []
        given = []
        for p in definition.get("policies") or []:
            if not isinstance(p, dict) or not isinstance(p.get("id"), int):
                continue
            pid, ver = p["id"], p.get("version")
            given.append(pid)
            try:
                compiled[pid] = self._compile_policy(pid, ver, p.get("document"))
            except _Bad as b:
                not_compiled.append({"policy_id": pid, "version": ver, "code": b.code, "path": b.path,
                                     "message": b.message()})

        # flatten: entries top first, each followed by its chain; only compiled policies take part. In a chain, a
        # policy that doesn't compile stops it: the policies below it are "behind" it, and an object that reaches it
        # has them skipped (unless the engine says otherwise). A policy outside a chain that doesn't compile is left
        # out alone.
        broken = {n["policy_id"] for n in not_compiled}
        self.chains: list[tuple[_Policy, ...]] = []
        flat: list[_Policy] = []
        for ids in chains_ids:
            members = []
            stopped_by = None
            for pid in ids:
                pol = compiled.get(pid)
                if pol is not None:
                    pol.pos = len(flat)
                    pol.i = pol.pos
                    pol.behind = stopped_by
                    flat.append(pol)
                    members.append(pol)
                elif pid in broken and stopped_by is None and len(ids) > 1 and engine.chain_stops_at_broken:
                    stopped_by = pid
            if members:
                self.chains.append(tuple(members))
        self.policies: tuple[_Policy, ...] = tuple(flat)
        self.n = len(flat)
        in_order = {p.id for p in flat}
        self.all_ids = tuple(p.id for p in flat)

        # who sets what, and the setters before each policy that tests an attribute
        self.setters: dict[str, tuple[int, ...]] = {}
        for p in flat:
            for (attr, _v, _r) in p.sets:
                self.setters.setdefault(attr, ())
                self.setters[attr] += (p.i,)
        for p in flat:
            for attr, ref in p.attr_refs.items():
                ref[0] = tuple(i for i in self.setters.get(attr, ()) if i < p.i)
        self.periods = set()
        for p in flat:
            self.periods |= p.periods

        # recheck_at: the date tests whose answer moves with time, by fact; and whether anything tests a date
        self._triggers: dict[str, dict] = {}
        for p in flat:
            for (fact, kind, period) in p.triggers:
                t = self._triggers.setdefault(fact, {"periods": {}, "before_today": False, "after_today": False})
                if period is not None:
                    t["periods"].setdefault(period, set()).add(kind)
                else:
                    t[kind] = True
        self.tests_dates = bool(self._triggers) or any(p.schedule is not None for p in flat) or bool(
            any(f in _DATE_FACTS for p in flat for f in p.facts_by_path.values()))
        self._recheck_on = engine.recheck and (bool(self._triggers) or any(p.schedule is not None for p in flat))

        # what one evaluation walks: each policy with its chain's number, its conditions and what it returns.
        # A fired entry and an attribute's "set" entry don't depend on the object, so each is made once and
        # shared by every result: callers read results and never change them.
        self._plan = []
        self._set_entries: dict[tuple[int, str], dict] = {}
        for n_chain, chain in enumerate(self.chains):
            for p in chain:
                p.fired_entry = {"policy_id": p.id, "version": p.version, "returned": p.then}
                for (attr, val, _r) in p.sets:
                    self._set_entries[(p.id, attr)] = {"state": "set", "value": val, "policy_id": p.id}
                self._plan.append((p, p.i, n_chain, p.applies, p.when,
                                   p.schedule.counted_from if p.schedule is not None else None, p.sets, p.fired_entry,
                                   p.behind))
        # the entity index (see _guard): which positions each entity bit makes worth walking
        self._pos_by_bit: dict[int, int] = {}
        self._unguarded_mask = 0
        self._default_outcome = [_NOT_REACHED] * self.n
        for p in flat:
            if p.behind is not None:
                p.guard = None                  # behind a policy that doesn't compile: always walked, to be skipped
            if p.guard is None:
                self._unguarded_mask |= 1 << p.i
                continue
            self._default_outcome[p.i] = NO_HIT
            g = p.guard
            while g:
                low = g & -g
                self._pos_by_bit[low] = self._pos_by_bit.get(low, 0) | (1 << p.i)
                g ^= low
        self._unguarded_plan = [e for e in self._plan if e[0].guard is None]
        self._unguarded_idx = tuple(e[1] for e in self._unguarded_plan)
        self.indexed = sum(1 for p in flat if p.guard is not None)

        self.report = {
            "library": __version__,
            "program_id": self.program_id,
            "type": self.type,
            "order_version": self.order_version,
            "stamp": self.stamp,
            "compiled": [{"policy_id": p.id, "version": p.version} for p in flat],
            "not_compiled": not_compiled,
            "not_in_order": [pid for pid in given if pid in compiled and pid not in in_order],
            "repeated_in_order": repeated,
            "chain_stopped_by": sorted({p.behind for p in flat if p.behind is not None}),
        }
        self._now_cache: tuple[Any, _Now] | None = None
        self._rt_cache = None

    # ------------------------------------------------------------------ compile
    def _compile_policy(self, pid: int, version: Any, doc: Any) -> _Policy:
        if isinstance(doc, str):
            try:
                doc = json.loads(doc)
            except ValueError:
                raise _Bad("wrong_type", "", "the document isn't JSON")
        if not isinstance(doc, dict):
            raise _Bad("wrong_type", "", "the document isn't an object")
        for k in doc:
            if k not in _POLICY_KEYS:
                raise _Bad("unknown_key", k)
        if "v" not in doc:
            raise _Bad("missing", "v")
        if doc.get("v") != FORMAT_VERSION:
            raise _Bad("value_invalid", "v", "this build reads format version 1")
        if doc.get("type") != self.type:
            raise _Bad("value_invalid" if "type" in doc else "missing", "type", "the policy's type isn't the definition's")
        ctx = _PolicyCtx(self, self.type)
        pol = _Policy()
        pol.id, pol.version = pid, version
        pol.i = pol.pos = -1
        a = doc.get("applies_to")
        pol.applies, pol.applies_x = (None, None) if a is None else _compile_cond(ctx, a, "applies_to", True, 0)
        w = doc.get("when")
        pol.when, pol.when_x = (None, None) if w is None else _compile_cond(ctx, w, "when", False, 0)
        pol.guard = _guard(self, w)
        then = doc.get("then")
        if then is None:
            raise _Bad("missing", "then")
        if not isinstance(then, list):
            raise _Bad("wrong_type", "then")
        if not then:
            raise _Bad("missing", "then")
        pol.sets = tuple(self._check_actions(then, "then"))
        pol.then = then
        pol.schedule = None
        sch = doc.get("schedule")
        if sch is not None:
            pol.schedule = self._compile_schedule(sch)
        pol.facts_by_path = ctx.facts_by_path
        pol.attr_refs = ctx.attr_refs
        pol.tests_attrs = tuple(ctx.attr_refs.keys())
        pol.periods = ctx.periods
        pol.triggers = ctx.triggers
        pol.behind = None
        return pol

    def _check_actions(self, calls: list, path: str) -> list[tuple[str, str, int]]:
        sets = []
        for i, c in enumerate(calls):
            p = f"{path}[{i}]"
            if not isinstance(c, dict):
                raise _Bad("wrong_type", p)
            for k in c:
                if k not in ("action", "with"):
                    raise _Bad("unknown_key", f"{p}.{k}")
            act = c.get("action")
            if not isinstance(act, str):
                raise _Bad("wrong_type" if "action" in c else "missing", f"{p}.action")
            if act not in self.actions:
                raise _Bad("not_found", f"{p}.action", "the action isn't in the Action library for this type")
            wth = c.get("with")
            if wth is not None and not isinstance(wth, dict):
                raise _Bad("wrong_type", f"{p}.with")
            if act == "set_attribute":
                wth = wth or {}
                attr, val = wth.get("attribute"), wth.get("value")
                if not isinstance(attr, str):
                    raise _Bad("wrong_type" if "attribute" in wth else "missing", f"{p}.with.attribute")
                if attr not in self.ranks:
                    raise _Bad("not_found", f"{p}.with.attribute", "the attribute isn't in the program's lists")
                if not isinstance(val, str):
                    raise _Bad("wrong_type" if "value" in wth else "missing", f"{p}.with.value")
                if val not in self.ranks[attr]:
                    raise _Bad("not_found", f"{p}.with.value", "the value isn't in the attribute's list")
                sets.append((attr, val, self.ranks[attr][val]))
        return sets

    def _compile_schedule(self, sch: Any) -> _Schedule:
        if self.type != "retention":
            raise _Bad("value_invalid", "schedule", "a schedule is for retention only")
        if not isinstance(sch, dict):
            raise _Bad("wrong_type", "schedule")
        for k in sch:
            if k not in _SCHEDULE_KEYS:
                raise _Bad("unknown_key", f"schedule.{k}")
        s = _Schedule()
        kf = sch.get("keep_for")
        if kf is None:
            raise _Bad("missing", "schedule.keep_for")
        if not isinstance(kf, dict) or set(kf.keys()) != {"n", "unit"}:
            raise _Bad("value_invalid", "schedule.keep_for", "keep_for is {n, unit}")
        if not isinstance(kf["n"], int) or isinstance(kf["n"], bool) or kf["n"] < 1:
            raise _Bad("value_invalid", "schedule.keep_for.n", "n is a whole number from 1")
        if kf["unit"] not in _KEEP_UNITS:
            raise _Bad("value_invalid", "schedule.keep_for.unit", "the unit is days, months or years")
        s.keep_n, s.keep_unit = kf["n"], kf["unit"]
        cf = sch.get("counted_from")
        if cf is None:
            raise _Bad("missing", "schedule.counted_from")
        if isinstance(cf, dict):
            raise _Bad("not_built", "schedule.counted_from", "a column is for the rows of a table")
        if cf not in _DATE_FACTS:
            raise _Bad("value_invalid", "schedule.counted_from", "it is created, last_changed or last_accessed")
        s.counted_from = cf
        self.engine._use_date(cf)
        ds = sch.get("due_soon_days", 0)
        if ds is None:
            ds = 0
        if not isinstance(ds, int) or isinstance(ds, bool) or not 0 <= ds <= 3650:
            raise _Bad("value_invalid", "schedule.due_soon_days", "a whole number from 0 to 3650")
        s.due_soon_days = ds
        at_end = sch.get("at_end")
        if at_end is None:
            s.at_end = []
        else:
            if not isinstance(at_end, list):
                raise _Bad("wrong_type", "schedule.at_end")
            if len(at_end) > 10:
                raise _Bad("limit", "schedule.at_end")
            self._check_actions(at_end, "schedule.at_end")
            s.at_end = at_end
        return s

    # ------------------------------------------------------------------ evaluate
    def _now(self, now: Any) -> _Now:
        c = self._now_cache
        if c is not None and c[0] == now:
            return c[1]
        nw = _Now(now, self.engine.tz, self.periods)
        self._now_cache = (now, nw)
        return nw

    def evaluate(self, obj: PreparedObject | dict, now: Any, explain: bool = False,
                 data_estates: Iterable[int] | None = None) -> dict:
        """One object, against this program's policies of this type. An object that can't be judged comes back as
        {"key", "error"}; only a "now" that can't be used raises."""
        return self._one(obj, self._now(now), explain, data_estates)

    def evaluate_many(self, objs: Iterable[PreparedObject | dict], now: Any, explain: bool = False) -> list[dict]:
        """A batch, with "now" and its cut-offs worked out once. One result for each object, in its place; an object
        that can't be judged is {"key", "error"} and the others are judged."""
        nw = self._now(now)
        return [self._one(o, nw, explain, None) for o in objs]

    def _one(self, obj, nw: _Now, explain: bool, estates_override) -> dict:
        if isinstance(obj, PreparedObject):
            o = obj
        else:
            try:
                o = self.engine.prepare(obj)
            except Exception:
                return {"key": obj.get("key") if isinstance(obj, dict) else None, "error": "facts_invalid"}
        try:
            return self._run(o, nw, explain, estates_override)
        except Exception:
            return {"key": o.key, "error": "judge_failed"}

    def _run(self, o: PreparedObject, nw: _Now, explain: bool, estates_override) -> dict:
        if o.regv != self.engine._regv:
            _refresh(self.engine, o)
        if explain:
            return self._run_explain(o, nw, estates_override)
        st = _State()
        st.now = nw
        st.attrs = attrs = {}
        st.estates = frozenset(estates_override) if estates_override is not None else o.estates
        em = o.emask
        if em is None:
            # nothing read: every policy is walked
            st.outcome = outcome = [_NOT_REACHED] * self.n
            plan = self._plan
        else:
            # The entity index: a policy whose condition can't be true without one of its entities, on an
            # object that has none of them, didn't hit; it starts as decided and isn't walked.
            st.outcome = outcome = self._default_outcome[:]
            cand = 0
            m = em
            pos_by_bit = self._pos_by_bit
            while m:
                low = m & -m
                cand |= pos_by_bit.get(low, 0)
                m ^= low
            if not cand:
                plan = self._unguarded_plan
            else:
                idx = list(self._unguarded_idx)
                while cand:
                    low = cand & -cand
                    idx.append(low.bit_length() - 1)
                    cand ^= low
                idx.sort()
                full = self._plan
                plan = [full[j] for j in idx]
        fired = []
        skipped = None
        skipped_attrs = None
        ends = None
        hit_chain = -1
        dts = o.dt
        for (p, i, chain, applies, when, sched_fact, sets, fired_entry, behind) in plan:
            if chain == hit_chain:
                outcome[i] = PASSED_OVER
                continue
            if behind is not None:
                # nothing above it in the chain hit, so the object reached the policy that doesn't compile
                outcome[i] = SKIPPED
                if skipped is None:
                    skipped, skipped_attrs = [], set()
                skipped.append({"policy_id": p.id, "version": p.version, "code": "chain_stopped", "fact": None,
                                "path": None, "stopped_by": behind})
                for (attr, _v, _r) in sets:
                    skipped_attrs.add(attr)
                continue
            a = True if applies is None else applies(o, st)
            if a is False:
                outcome[i] = OUT_OF_SCOPE
                continue
            w = True if when is None else when(o, st)
            if w is False:
                outcome[i] = NO_HIT
                continue
            if a is True and w is True and (sched_fact is None or dts.get(sched_fact) is not None):
                outcome[i] = HIT
                hit_chain = chain
                for (attr, val, rank) in sets:
                    cur = attrs.get(attr)
                    if cur is None or rank < cur[0]:
                        attrs[attr] = (rank, val, p.id, i)
                if sched_fact is None:
                    fired.append(fired_entry)
                else:
                    f = dict(fired_entry)
                    f["retention"], end_epoch = self._retention(p.schedule, o, nw)
                    fired.append(f)
                    if ends is None:
                        ends = []
                    ends.append(end_epoch)
                continue
            outcome[i] = SKIPPED
            if skipped is None:
                skipped, skipped_attrs = [], set()
            skipped.append(self._skip_entry(p, o, st, _SKIPPED_SCHEDULE if (a is True and w is True) else SKIPPED, None))
            for (attr, _v, _r) in sets:
                skipped_attrs.add(attr)
        return self._result(o, nw, fired, attrs, skipped, skipped_attrs, outcome, None, ends)

    def _result(self, o, nw, fired, attrs, skipped, skipped_attrs, outcome, xs, ends) -> dict:
        # the attributes this definition can set, as they stand at the end
        attributes = {}
        for attr in self.setters:
            s = attrs.get(attr)
            if s is not None:
                attributes[attr] = self._set_entries[(s[2], attr)]
            elif skipped_attrs and attr in skipped_attrs:
                attributes[attr] = _STATE_NOT_EVALUATED
            else:
                attributes[attr] = _STATE_NONE
        if skipped is None:
            judged = self.all_ids
            skipped = _EMPTY
        else:
            sk = {e["policy_id"] for e in skipped}
            judged = tuple([pid for pid in self.all_ids if pid not in sk])
        return {
            "key": o.key,
            "program_id": self.program_id,
            "type": self.type,
            "order_version": self.order_version,
            "stamp": self.stamp,
            "now": nw.iso,
            "fired": fired,
            "attributes": attributes,
            "skipped": skipped,
            "judged": judged,
            "recheck_at": self._recheck(o, nw, ends) if self._recheck_on else None,
            "explain": xs,
        }

    def _run_explain(self, o: PreparedObject, nw: _Now, estates_override) -> dict:
        st = _State()
        st.now = nw
        st.attrs = attrs = {}
        st.outcome = outcome = [_NOT_REACHED] * self.n
        st.estates = frozenset(estates_override) if estates_override is not None else o.estates
        fired = []
        skipped = None
        skipped_attrs = None
        ends = None
        xs = []
        for chain in self.chains:
            hit_by = None
            for p in chain:
                if hit_by is not None:
                    outcome[p.i] = PASSED_OVER
                    xs.append({"policy_id": p.id, "outcome": "passed_over", "passed_over_by": hit_by.id,
                               "decided_by": [], "tests": {}})
                    continue
                if p.behind is not None:
                    outcome[p.i] = SKIPPED
                    xs.append({"policy_id": p.id, "outcome": "skipped", "stopped_by": p.behind,
                               "decided_by": [], "tests": {}})
                    if skipped is None:
                        skipped, skipped_attrs = [], set()
                    skipped.append({"policy_id": p.id, "version": p.version, "code": "chain_stopped", "fact": None,
                                    "path": None, "stopped_by": p.behind})
                    for (attr, _v, _r) in p.sets:
                        skipped_attrs.add(attr)
                    continue
                res, entry = self._judge_explain(p, o, st)
                xs.append(entry)
                if type(res) is tuple or res == SKIPPED:
                    outcome[p.i] = SKIPPED
                    if skipped is None:
                        skipped, skipped_attrs = [], set()
                    skipped.append(self._skip_entry(p, o, st, res, entry))
                    for (attr, _v, _r) in p.sets:
                        skipped_attrs.add(attr)
                    continue
                outcome[p.i] = res
                if res == HIT:
                    hit_by = p
                    for (attr, val, rank) in p.sets:
                        cur = attrs.get(attr)
                        if cur is None or rank < cur[0]:
                            attrs[attr] = (rank, val, p.id, p.i)
                    if p.schedule is None:
                        fired.append(p.fired_entry)
                    else:
                        f = dict(p.fired_entry)
                        f["retention"], end_epoch = self._retention(p.schedule, o, nw)
                        fired.append(f)
                        if ends is None:
                            ends = []
                        ends.append(end_epoch)
        return self._result(o, nw, fired, attrs, skipped, skipped_attrs, outcome, xs, ends)

    def _judge_explain(self, p: _Policy, o: PreparedObject, st: _State):
        """The same decision as the fast loop, saying which tests decided it."""
        rec: dict[str, Any] = {}
        entry = {"policy_id": p.id, "outcome": None, "decided_by": [], "tests": rec}
        a, wa = (True, ()) if p.applies_x is None else p.applies_x(o, st, rec)
        if a is False:
            entry["outcome"], entry["decided_by"] = "out_of_scope", list(wa)
            return OUT_OF_SCOPE, entry
        w, ww = (True, ("when",)) if p.when_x is None else p.when_x(o, st, rec)
        if w is False:
            entry["outcome"], entry["decided_by"] = "no_hit", list(ww)
            return NO_HIT, entry
        if a is None or w is None:
            entry["outcome"] = "skipped"
            entry["decided_by"] = (list(wa) if a is None else []) + (list(ww) if w is None else [])
            return SKIPPED, entry
        if p.schedule is not None and o.dt.get(p.schedule.counted_from) is None:
            entry["outcome"], entry["decided_by"] = "skipped", ["schedule.counted_from"]
            return _SKIPPED_SCHEDULE, entry
        entry["outcome"], entry["decided_by"] = "hit", list(ww)
        return HIT, entry

    def _skip_entry(self, p: _Policy, o: PreparedObject, st: _State, res, xentry) -> dict:
        if type(res) is tuple:
            return {"policy_id": p.id, "version": p.version, "code": "fact_missing",
                    "fact": p.schedule.counted_from, "path": "schedule.counted_from"}
        if xentry is None and len(p.facts_by_path) == 1:
            # one test in all: it is the one that wasn't known
            path, fact = next(iter(p.facts_by_path.items()))
            return {"policy_id": p.id, "version": p.version, "code": "fact_missing", "fact": fact, "path": path}
        if xentry is None:
            _res, xentry = self._judge_explain(p, o, st)
        path = xentry["decided_by"][0] if xentry["decided_by"] else None
        return {"policy_id": p.id, "version": p.version, "code": "fact_missing",
                "fact": p.facts_by_path.get(path) if path else None, "path": path}

    def _retention(self, s: _Schedule, o: PreparedObject, nw: _Now) -> dict:
        tz = self.engine.tz
        start_epoch = o.dt[s.counted_from][0]
        wall = _dt.datetime.fromtimestamp(start_epoch, tz).replace(tzinfo=None)
        try:
            end_wall = _shift(wall, s.keep_n, s.keep_unit, +1)
            end = end_wall.replace(tzinfo=tz)
            end_epoch = end.timestamp()
            soon_epoch = _wall_to_epoch(end_wall - _dt.timedelta(days=s.due_soon_days), tz)
            ends_iso = end.isoformat()
        except (OverflowError, ValueError):
            end_epoch = soon_epoch = float("inf")
            ends_iso = None
        if nw.epoch >= end_epoch:
            state = "past"
        elif nw.epoch >= soon_epoch:
            state = "due_soon"
        else:
            state = "within"
        out = {"ends": ends_iso, "state": state}
        if state == "past":
            out["at_end"] = s.at_end
        return out, end_epoch

    # ------------------------------------------------------------------ recheck_at
    def _recheck_table(self, nw: _Now):
        """For one "now": each date fact's periods ordered from the shortest (the latest cut-off), as cut-offs
        negated (for bisect), each row (cut-off, n, unit, an older_than test on it, a newer_than test on it)."""
        cached = self._rt_cache
        if cached is not None and cached[0] is nw:
            return cached[1]
        table = {}
        for fact, t in self._triggers.items():
            rows = sorted(((nw.cut[p], p[0], p[1], "older" in k, "newer" in k) for p, k in t["periods"].items()),
                          key=lambda r: -r[0])
            has_older = any(r[3] for r in rows)
            has_newer = any(r[4] for r in rows)
            table[fact] = ([-r[0] for r in rows], rows, has_older, has_newer, t["before_today"], t["after_today"])
        self._rt_cache = (nw, table)
        return table

    def _next_flip(self, epoch: float, n: int, unit: str):
        """(the moment now less (n, unit) reaches the object's date, whether that moment is attained). A day the
        month doesn't have makes the cut-off pass it at the first moment of the next month."""
        tz = self.engine.tz
        wall = _dt.datetime.fromtimestamp(epoch, tz).replace(tzinfo=None)
        try:
            t = _shift(wall, n, unit, +1)
            if unit in ("months", "years") and t.day != wall.day:
                y, m = (t.year + 1, 1) if t.month == 12 else (t.year, t.month + 1)
                return _wall_to_epoch(_dt.datetime(y, m, 1), tz), True
            return _wall_to_epoch(t, tz), False
        except (OverflowError, ValueError):
            return float("inf"), True

    def _recheck(self, o: PreparedObject, nw: _Now, ends) -> str | None:
        """The earliest moment after now at which a date test of this definition would answer differently for this
        object, the end of a fired retention period included; None when there is none."""
        best = _INF
        now_e = nw.epoch
        if ends:
            for e in ends:
                if now_e < e < best:
                    best = e
        if self._triggers:
            dts = o.dt
            for fact, (neg, rows, has_older, has_newer, before_today, after_today) in self._recheck_table(nw).items():
                d = dts.get(fact)
                if d is None:
                    continue
                epoch = d[0]
                if rows:
                    # older_than turns true when now less its period passes the date: the shortest such period whose
                    # cut-off is at or before the date (it is false there); newer_than turns false then: the shortest
                    # whose cut-off is before the date (it is true there)
                    k = bisect.bisect_left(neg, -epoch)
                    oi = -1 if has_older else -2
                    ni = -1 if has_newer else -2
                    nrows = len(rows)
                    while k < nrows and (oi == -1 or ni == -1):
                        r = rows[k]
                        if oi == -1 and r[3]:
                            oi = k
                        if ni == -1 and r[4] and r[0] < epoch:
                            ni = k
                        k += 1
                    if oi >= 0:
                        r = rows[oi]
                        flip, attained = self._next_flip(epoch, r[1], r[2])
                        c = flip if attained else flip + 1.0
                        if now_e < c < best:
                            best = c
                    if ni >= 0:
                        r = rows[ni]
                        flip = self._next_flip(epoch, r[1], r[2])[0] if ni != oi else flip
                        if now_e < flip < best:
                            best = flip
                if before_today or after_today:
                    day = d[1]
                    tz = self.engine.tz
                    if before_today and day >= nw.today:
                        c = _wall_to_epoch(_dt.datetime.combine(_dt.date.fromordinal(day + 1), _dt.time.min), tz)
                        if now_e < c < best:
                            best = c
                    if after_today and day > nw.today:
                        c = _wall_to_epoch(_dt.datetime.combine(_dt.date.fromordinal(day), _dt.time.min), tz)
                        if now_e < c < best:
                            best = c
        if best == _INF:
            return None
        return _dt.datetime.fromtimestamp(best, self.engine.tz).isoformat()
