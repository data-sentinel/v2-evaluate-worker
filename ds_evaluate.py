# ds_evaluate.py - Data Sentinel evaluate worker, Vantage (V2)
#
# Judges published objects against the active sensitive-data and retention policies of each program that holds them,
# with the policy library (ds_policy_lib, carried beside this file). It takes its work from the database in batches of
# one data source: objects due because publish published them, or a program's objects walked for an Evaluate now
# request. It reads no data source and writes no table: it calls the database's functions as sentinel_worker, by plain
# SQL, and sends ids, keys, counts and times, never a value found in an object.
#
# Built to worker core standard 2026-48-37 (library/worker-standard), except sections 3 and 8 to 11 (a run's queues and
# the connection library: this worker has neither), and to architect 2026-49-59 (the worker's specification), against
# the calls of db note 2026-48-20 as architect notes 2026-49-58 and 2026-49-61 change them.
#
# Layout of this file
#   1  settings            one Settings class, read once; a value that can't be used exits 2; the worker's report
#   2  logs                one format; ids, codes and counts only
#   3  reasons and health  code + params + one English sentence
#   4  the database        two links: the long-lived link (keepalives, a cheap statement) and the pool of 4
#   5  the contract        the nine functions this worker calls
#   6  a batch             definitions, compile marks, judging, the write, the lease, the ways of giving it up
#   7  the service         check-in, heartbeat, contract checks, reconnects, the idle loop
#   8  endpoints           /health /ready /status
#   9  main                the report, uvicorn, SIGTERM
#
__version__ = '2026.49.5'    # check-in on the base calls, one port setting (architect 2026-49-81); library 2026.49.2
STANDARD = "2026-48-37"

import asyncio
import json
import logging
import os
import platform
import random
import re
import sys
import time
from collections import OrderedDict
from datetime import datetime, timezone

import asyncpg
from quart import Quart, jsonify

import ds_policy_lib as L

WORKER_TYPE = "evaluate"

RENEW_AFTER_SEC = 120        # the lease is 5 minutes: renew when 2 minutes have passed since the claim or the last renewal
LEASE_SEC = 300
RENEW_BEFORE_WRITE_SEC = 60  # with less than this left of the lease, renew before writing (DB-84 section 7)
CONTRACT_SEC = 60            # the standard: the contract is checked every 60 seconds
CONTRACT_AFTER_BREAK = (5, 15, 30)
RECONNECT_MAX_SEC = 30
PING_SEC = 5                 # the long-lived link's cheap statement
HEARTBEAT_SEC = 30
CALL_SEC = 10.0              # a short call: check-in, heartbeat, renew, release, a compile mark
BATCH_CALL_SEC = 120.0       # the claim, a definition, the write: 5,000 objects
POOL_STATEMENT_SEC = 130     # the pool's statement timeout, above the longest call's own
POLL_JITTER = 0.2            # each wait between asks varies by up to a fifth either way
SHUTDOWN_BATCH_SEC = 30      # SIGTERM: the batch in hand is written if that takes under 30 seconds, else released
SHUTDOWN_SEC = 36            # SIGTERM: everything, inside the service's 40-second stop grace
DEFINITIONS_KEPT = 64        # compiled definitions kept, least recently used out
MESSAGE_MAX = 200

log = logging.getLogger("ds_evaluate")


# =====================================================================================
# 1. Settings
# =====================================================================================
class SettingsError(Exception):
    def __init__(self, variable, why):
        super().__init__(variable + ": " + why)
        self.variable = variable
        self.why = why


SECRETS_DIR = "/run/secrets"     # the secret files for the database's address (standard section 4)


def _secret_text(path, name=None):
    """A secret file's value: the platform's files hold {"<name>": "<value>"}; a file that isn't that is taken as it
    is, with the line end removed."""
    with open(path, "r", encoding="utf-8") as f:
        raw = f.read()
    key = name or os.path.basename(path)
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict) and key in obj:
            return str(obj[key])
    except ValueError:
        pass
    return raw.strip("\r\n")


def read_database_password(path):
    """The database password: a Docker secret mounted as a file and read as it is, at every connect, so a rotated
    secret is picked up by the next one."""
    return _secret_text(path)


class Settings(object):
    """Every setting, read once at start from the environment."""

    def __init__(self, env=None):
        e = os.environ if env is None else env

        def text(name, default=None):
            v = e.get(name)
            v = v.strip() if isinstance(v, str) else v
            return v if v else default

        def integer(name, default, lo, hi):
            raw = text(name)
            if raw is None:
                return default
            try:
                v = int(raw)
            except ValueError:
                raise SettingsError(name, "must be a whole number")
            if v < lo or v > hi:
                raise SettingsError(name, "must be from " + str(lo) + " to " + str(hi))
            return v

        self.service = text("DS_SERVICE", "ds_evaluate")
        self.address = text("DS_SERVICE_EXTERNAL_HOST", self.service)
        # one port setting (architect 2026-49-81 section 3): it listens on it inside its container and shows it
        self.port = integer("DS_SERVICE_EXTERNAL_PORT", 6800, 1, 65535)

        def repository(env_name, secret_name, default=None):
            v = text(env_name)
            if v is not None:
                return v
            path = os.path.join(SECRETS_DIR, secret_name)
            if os.path.isfile(path):
                try:
                    v = _secret_text(path, secret_name).strip()
                except OSError as exc:
                    raise SettingsError(env_name, "the secret file " + path + " can't be read ("
                                        + type(exc).__name__ + ")")
                if v:
                    return v
            if default is None:
                raise SettingsError(env_name, "not set, and there is no secret file " + path)
            return default

        self.db_host = repository("DS_DB_HOST", "repository_host")
        port = repository("DS_DB_PORT", "repository_port", "5432")
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise SettingsError("DS_DB_PORT", "'" + port + "' (or the repository_port secret) is not a port number")
        self.db_port = int(port)
        self.db_name = repository("DS_DB_NAME", "repository_name", "data_sentinel")
        self.db_user = repository("DS_DB_USER", "repository_username", "sentinel_worker")
        self.db_password_file = text("DS_DB_PASSWORD_FILE", os.path.join(SECRETS_DIR, "sentinel_worker_password"))
        if not os.path.isfile(self.db_password_file):
            raise SettingsError("DS_DB_PASSWORD_FILE", "there is no file " + self.db_password_file)
        try:
            read_database_password(self.db_password_file)
        except OSError as exc:
            raise SettingsError("DS_DB_PASSWORD_FILE", self.db_password_file + " can't be read ("
                                + type(exc).__name__ + ")")

        self.poll_sec = integer("DS_POLL_SEC", 5, 1, 20)
        self.batch = integer("DS_EVALUATE_BATCH", 5000, 1, 5000)        # its own (specification section 3)
        self.log_dir = text("DS_LOG_DIR", "/mnt/logs")
        self.log_level = (text("DS_LOG_LEVEL", "info") or "info").lower()
        if self.log_level not in ("debug", "info", "warning", "error"):
            raise SettingsError("DS_LOG_LEVEL", "must be debug, info, warning or error")


# ---- the worker's report (standard section 18): what it was given and what it can do
SETTINGS_KNOWN = (
    ("DS_SERVICE", "ds_evaluate", False),
    ("DS_SERVICE_EXTERNAL_HOST", None, False),            # default: DS_SERVICE
    ("DS_SERVICE_EXTERNAL_PORT", "6800", False),
    ("DS_DB_HOST", None, True),                           # default: the secret file repository_host
    ("DS_DB_PORT", "5432", True),
    ("DS_DB_NAME", "data_sentinel", True),
    ("DS_DB_USER", "sentinel_worker", True),
    ("DS_DB_PASSWORD_FILE", SECRETS_DIR + "/sentinel_worker_password", False),
    ("DS_POLL_SEC", "5", False),
    ("DS_EVALUATE_BATCH", "5000", False),
    ("DS_LOG_DIR", "/mnt/logs", False),
    ("DS_LOG_LEVEL", "info", False),
)
SECRET_FILES = ("repository_host", "repository_port", "repository_name", "repository_username")


def _file_state(path):
    """found, not_found or unreadable: never the content, never its length."""
    if not os.path.exists(path):
        return "not_found"
    try:
        with open(path, "rb") as f:
            f.read(1)
        return "found"
    except OSError:
        return "unreadable"


def _platform():
    m = platform.machine().lower()
    return "linux/" + {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(m, m)


def library_line():
    """The report's one line in loaded: the policy library, and the facts it evaluates."""
    facts = [k for k in L.fact_keys("object") if L.FACTS[k]["built"]]
    return {"kind": "policy_library", "name": "ds_policy_lib", "version": L.VERSION, "count": len(facts),
            "ok": True, "why": None}


def build_report(env=None):
    """(the report as one document, the same as log lines). One function, used for the log at start and for the
    check-in, so the two never disagree. Built from the environment as it is, before the settings are checked."""
    e = os.environ if env is None else env

    def raw(name):
        v = e.get(name)
        v = v.strip() if isinstance(v, str) else v
        return v or None

    settings, lines = [], []
    try:
        uid, gid = os.getuid(), os.getgid()
    except AttributeError:
        uid = gid = None
    lines.append("report " + kv(uid=uid, gid=gid))
    for name, default, hidden in SETTINGS_KNOWN:
        v = raw(name)
        if name == "DS_SERVICE_EXTERNAL_HOST":
            default = raw("DS_SERVICE") or "ds_evaluate"
        if name == "DS_DB_HOST" and _file_state(os.path.join(SECRETS_DIR, "repository_host")) == "found":
            default = "(secret)"
        frm = "set" if v is not None else ("default" if default is not None else "missing")
        item = {"name": name, "value": None if hidden else (v if v is not None else default), "from": frm}
        if hidden:
            item["hidden"] = True
            lines.append("report setting " + name + " " + kv(**{"from": frm}))
        else:
            lines.append("report setting " + name + "=" + str(item["value"]) + " " + kv(**{"from": frm}))
        settings.append(item)
    sd_exists = os.path.isdir(SECRETS_DIR)
    sd_list = sd_exists and os.access(SECRETS_DIR, os.R_OK | os.X_OK)
    lines.append("report secrets_dir path=" + SECRETS_DIR + " " + kv(exists="yes" if sd_exists else "no",
                                                                     listable="yes" if sd_list else "no"))
    secrets = []
    for n in SECRET_FILES:
        st = _file_state(os.path.join(SECRETS_DIR, n))
        secrets.append({"name": n, "state": st})
        lines.append("report secret " + n + " " + kv(state=st))
    pw = raw("DS_DB_PASSWORD_FILE") or (SECRETS_DIR + "/sentinel_worker_password")
    st = _file_state(pw)
    secrets.append({"name": os.path.basename(pw), "state": st})
    lines.append("report password_file path=" + pw + " " + kv(state=st))
    logdir = raw("DS_LOG_DIR") or "/mnt/logs"
    l_exists = os.path.isdir(logdir)
    l_usable = l_exists and os.access(logdir, os.W_OK | os.X_OK)
    folders = [{"setting": "DS_LOG_DIR", "path": logdir, "needs": "write", "exists": l_exists, "usable": l_usable}]
    lines.append("report folder DS_LOG_DIR path=" + logdir + " " + kv(needs="write", exists="yes" if l_exists else "no",
                                                                       usable="yes" if l_usable else "no"))
    lib = library_line()
    lines.append("report loaded " + kv(kind=lib["kind"], name=lib["name"], version=lib["version"], count=lib["count"],
                                       ok="yes"))
    known = {n for n, _d, _h in SETTINGS_KNOWN}
    unknown = sorted(k for k in e if k.startswith("DS_") and k not in known)
    lines.append("report unknown_settings names=" + (",".join(unknown) if unknown else "-"))
    doc = {"standard": STANDARD,
           "build": {"worker": __version__, "connect": None, "python": sys.version.split()[0], "platform": _platform(),
                     "uid": uid, "gid": gid},
           "mode": None, "settings": settings, "secrets": secrets, "folders": folders,
           "reads": [],              # evaluate reads no data source: it works on what the database holds
           "loaded": [lib], "unknown_settings": unknown}
    return doc, lines


# =====================================================================================
# 2. Logs
# =====================================================================================
class _NoTraceback(logging.Formatter):
    """The standard's format. A record carrying an exception gets the exception's class instead of its traceback
    and its text."""

    def format(self, record):
        exc = record.exc_info
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        line = super().format(record)
        if exc and exc[0] is not None:
            line += " (" + exc[0].__name__ + ")"
        return line.splitlines()[0] if line else line


report_log = logging.getLogger("ds_evaluate.report")    # the report and the settings' verdict: written at any level


def setup_logging(env=None):
    """Set up from the environment as it is, before the settings are checked, so the report is in the log file too
    when a setting is wrong (standard 18.1). A level that can't be used is info here; the settings then say so."""
    e = os.environ if env is None else env
    service = (e.get("DS_SERVICE") or "").strip() or "ds_evaluate"
    log_dir = (e.get("DS_LOG_DIR") or "").strip() or "/mnt/logs"
    level = (e.get("DS_LOG_LEVEL") or "").strip().lower() or "info"
    if level not in ("debug", "info", "warning", "error"):
        level = "info"
    fmt = _NoTraceback("%(asctime)s|%(levelname)s|%(message)s")
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
    out = logging.StreamHandler(sys.stdout)
    out.setFormatter(fmt)
    root.addHandler(out)
    if os.path.isdir(log_dir):
        try:
            fh = logging.FileHandler(os.path.join(log_dir, service + ".log"), encoding="utf-8")
            fh.setFormatter(fmt)
            root.addHandler(fh)
        except OSError:
            pass
    root.setLevel(logging.WARNING)
    log.setLevel(getattr(logging, level.upper()))
    report_log.setLevel(logging.INFO)
    report_log.propagate = False
    for h in root.handlers:
        report_log.addHandler(h)
    for name in ("quart", "uvicorn", "uvicorn.error", "uvicorn.access", "asyncpg", "hypercorn", "asyncio"):
        logging.getLogger(name).setLevel(logging.WARNING)


def kv(**items):
    """key=value pairs: values are ids, codes and counts, never a name, a key of an entity, a path or a label."""
    return " ".join(k + "=" + str(v) for k, v in items.items())


HINT_CODE = re.compile(r"^[a-z0-9_]{1,60}$")
ERROR_CODE = re.compile(r"^[a-z0-9_.-]{1,40}$")     # an error entry's code (DB-84 section 6)


def _code(text):
    """A database's hint, or its state, as it may go in a log line, /status or a release message: as it is when it
    is a code (lower-case letters, digits and underscores, 60 at most), otherwise "other" (architect 2026-49-67
    section 2.4). The database refuses with codes; this keeps a line safe if one ever isn't."""
    t = "" if text is None else str(text)
    return t if HINT_CODE.match(t) else "other"


SQLSTATE = re.compile(r"^[0-9A-Z]{5}$")


def _said(r):
    """What a refusal said, for a log line or /status: its hint when it has one (as _code has it), else its SQLSTATE
    when that is one (five digits and capitals), else "other"."""
    if r.hint:
        return _code(r.hint)
    st = "" if r.sqlstate is None else str(r.sqlstate)
    return st if SQLSTATE.match(st) else "other"


def where(exc):
    """An exception as its class and where it happened, never its text or a traceback."""
    tb = exc.__traceback__
    last = None
    while tb is not None:
        last = tb
        tb = tb.tb_next
    place = (last.tb_frame.f_code.co_name + ":" + str(last.tb_lineno)) if last else "?"
    return type(exc).__name__ + "@" + place


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def ms(t0):
    return int(round((time.monotonic() - t0) * 1000))


# =====================================================================================
# 3. Reasons and the health summary
# =====================================================================================
# A release's message: one code, its params and one sentence; no full stop, 200 characters at most. The database keeps
# the sentence (db note 2026-48-20 section 4: the reason a request fails after its fourth try).
REASONS = {
    "results_invalid": ("The database refused the results: {codes}", ("codes",)),
    "definition_unusable": ("The definition of program {program_id} for {type} could not be compiled: {code}",
                            ("program_id", "type", "code")),
    "batch_unreadable": ("The batch could not be read: {code}", ("code",)),
    "unexpected": ("The worker failed unexpectedly: {reason}", ("reason",)),
}
REASONS_WHEN = {
    "results_invalid": "a release as failed after the write was refused with results_invalid: codes are the database's "
                       "problem codes with how many of each (location, program, policy, fact, period_ends, recheck_at, "
                       "stamp, missing, error), never a value. The same write is never sent again",
    "definition_unusable": "a release as failed: sys_get_policy_definition answered something the library refuses as a "
                           "whole (code: definition_invalid, type_invalid, type_not_built, order_invalid, "
                           "time_zone_mismatch), a time zone this image doesn't know (code: time_zone_unknown), or the "
                           "database refused to give it (code: its hint, such as evaluation_not_running)",
    "batch_unreadable": "a release as failed: the claim's answer lacks what the worker needs (code: now_missing, "
                        "data_source_missing, objects_missing, judge_missing)",
    "unexpected": "a release as failed for the worker's own fault: an exception in its own code, or a refusal it "
                  "doesn't know. reason is the exception's class or the refusal's hint, never its text",
}

HEALTH = {
    "idle": ("work", "Idle", ()),
    "evaluating_due": ("work", "Evaluating objects as they are published", ()),
    "evaluating_request": ("work", "Evaluating objects for an Evaluate now request", ("evaluation_id",)),
    "contract_missing": ("problem", "The database is missing functions this worker needs", ("missing",)),
    "starting": ("problem", "The worker is still starting", ()),
    "reconnecting": ("problem", "The worker is reconnecting to the database", ()),
    "stopping": ("problem", "The worker is stopping", ()),
}
# The standard's own codes and sentences (standard 2026-48-37 section 7): word for word, "from": "standard"
HEALTH_FROM_STANDARD = ("idle", "starting", "reconnecting", "stopping", "contract_missing")
HEALTH_WHEN = {
    "idle": "holds no batch",
    "evaluating_due": "holds a batch of objects due because publish published them (feed due)",
    "evaluating_request": "holds a batch of a program's objects walked for an Evaluate now request (feed request); "
                          "params.evaluation_id is the request's id",
    "contract_missing": "the contract check found functions missing, not executable, or without a parameter the "
                        "worker sends. The function names are in params.missing, not in the text. Not ready",
    "starting": "not yet ready: before the first contract check and the check-in",
    "reconnecting": "the link to the database broke after check-in. Not ready; a batch in hand is kept and written "
                    "after the reconnect if its lease still runs",
    "stopping": "SIGTERM: the status is stopping",
}


def codes_documents():
    """(health codes, reasons): this worker's own, as the JSON it sends with each hand-off."""
    health = {"version": "evaluate " + __version__, "worker_type": WORKER_TYPE, "standard": STANDARD, "codes": [
        {"key": k, "code": code, "text": t, "params": list(p), "when": HEALTH_WHEN[code],
         "from": "standard" if code in HEALTH_FROM_STANDARD else "evaluate"}
        for code, (k, t, p) in HEALTH.items()]}
    reasons = {"version": "evaluate " + __version__,
               "note": "The messages this worker sends with sys_post_evaluate_release as failed. A release as stopping "
                       "or changed sends none. One code for one sentence, no full stop, 200 characters at most. The "
                       "sentence goes in v_message; the code is the first word the log line gives",
               "reasons": [{"code": code, "params": list(p), "text": t, "where": REASONS_WHEN[code],
                            "sent_by": "evaluate"} for code, (t, p) in REASONS.items()]}
    return health, reasons


def _sentence(template, params):
    text = template.format(**{k: ("?" if v is None else v) for k, v in params.items()})
    text = " ".join(text.split()).rstrip(" .")
    return text if len(text) <= MESSAGE_MAX else text[:MESSAGE_MAX - 1].rstrip() + "…"


def reason(code, params=None):
    params = dict(params or {})
    template, keys = REASONS[code]
    params = {k: params.get(k) for k in keys}
    return {"code": code, "params": params, "text": _sentence(template, params)}


def health_item(code, params=None):
    _key, template, keys = HEALTH[code]
    params = dict(params or {})
    if "missing" in keys:
        return {"code": code, "params": {"missing": list(params.get("missing") or [])}, "text": _sentence(template, {})}
    shown = {k: params.get(k) for k in keys}
    return {"code": code, "params": shown, "text": _sentence(template, shown)}


# =====================================================================================
# 4. The database: two links (standard section 5)
# =====================================================================================
class DbGone(Exception):
    """The call didn't get an answer: no link, a dropped link, or a time limit. Its outcome is unknown."""


class ContractBroken(Exception):
    """The function or a parameter is gone or changed (42883, 3F000, 42501, 42P01): back to the contract check."""

    def __init__(self, fn, sqlstate, cls):
        super().__init__(str(fn) + " " + str(sqlstate))
        self.fn = fn
        self.sqlstate = sqlstate
        self.cls = cls


class DbRefusal(Exception):
    """The database answered with an error. Matched on its HINT, never on the message. detail: the refusal's
    details as the database gave them (JSON in DETAIL), or None."""

    def __init__(self, sqlstate, hint, cls="PostgresError", detail=None):
        super().__init__(str(sqlstate) + " " + str(hint))
        self.sqlstate = sqlstate
        self.hint = hint
        self.cls = cls
        self.detail = detail


class NotService(Exception):
    """The login isn't the workers' login: log it and exit 1."""


CONTRACT_STATES = {"42883", "3F000", "42501", "42P01"}


def _is_link_error(exc):
    if isinstance(exc, (OSError, ConnectionError, asyncpg.exceptions.InterfaceError)):
        return True
    if isinstance(exc, asyncpg.exceptions.PostgresConnectionError):
        return True
    st = getattr(exc, "sqlstate", None) or ""
    return st.startswith("08") or st in ("57P01", "57P02", "57P03")


def _set_keepalive(con):
    """TCP keepalives on the long-lived link: idle 30 s, interval 10 s, 3 probes."""
    try:
        import socket
        tr = getattr(con, "_transport", None)
        sock = tr.get_extra_info("socket") if tr is not None else None
        if sock is None:
            return
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for opt, val in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
            if hasattr(socket, opt):
                sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), val)
    except Exception:
        pass


def _json(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def _detail(e):
    d = getattr(e, "detail", None)
    if isinstance(d, str):
        try:
            return json.loads(d)
        except ValueError:
            return None
    return d if isinstance(d, (dict, list)) else None


class Database(object):
    """The long-lived link (keepalives and a cheap statement at every poll; no LISTEN and no lock in this build) and
    a pool of 4 for every call."""

    def __init__(self, settings):
        self.s = settings
        self.link = None
        self.pool = None
        self.connected = False
        self.generation = 0
        self.on_contract_broken = None

    def _kwargs(self, statement_timeout=None):
        ss = {"application_name": self.s.service}
        if statement_timeout:
            ss["statement_timeout"] = statement_timeout
        return dict(host=self.s.db_host, port=self.s.db_port, database=self.s.db_name, user=self.s.db_user,
                    password=lambda: read_database_password(self.s.db_password_file),
                    statement_cache_size=0, server_settings=ss, timeout=10)

    async def connect(self):
        await self.close()
        try:
            link = await asyncpg.connect(**self._kwargs())
            self.link = link
            _set_keepalive(link)
            link.add_termination_listener(self._link_ended)
            self.pool = await asyncpg.create_pool(min_size=1, max_size=4,
                                                  **self._kwargs(str(POOL_STATEMENT_SEC) + "s"))
        except asyncpg.PostgresError as e:
            await self.close()
            if getattr(e, "hint", None) == "not_service":
                raise NotService()
            raise DbGone(type(e).__name__)
        except Exception as e:
            await self.close()
            raise DbGone(type(e).__name__)
        self.connected = True
        self.generation += 1

    def _link_ended(self, con):
        if con is self.link:
            self.mark_gone()

    async def close(self):
        self.connected = False
        link, pool = self.link, self.pool
        self.link = self.pool = None
        if link is not None:
            try:
                await asyncio.wait_for(link.close(), 2)
            except Exception:
                link.terminate()
        if pool is not None:
            try:
                await asyncio.wait_for(pool.close(), 2)
            except Exception:
                pool.terminate()

    def mark_gone(self):
        if self.connected:
            log.warning("db_lost")
        self.connected = False

    async def ping(self):
        if not self.connected or self.link is None:
            raise DbGone("not_connected")
        try:
            await self.link.fetchval("select 1", timeout=PING_SEC)
        except Exception as e:
            self.mark_gone()
            raise DbGone(type(e).__name__)

    async def _pool_fetch(self, sql, args, timeout, many=False):
        if not self.connected or self.pool is None:
            raise DbGone("not_connected")
        try:
            async with self.pool.acquire(timeout=timeout) as con:
                if many:
                    return await con.fetch(sql, *args, timeout=timeout + 1)
                return await con.fetchval(sql, *args, timeout=timeout + 1)
        except asyncpg.exceptions.QueryCanceledError:
            raise DbGone("timeout")
        except asyncpg.PostgresError as e:
            hint = getattr(e, "hint", None)
            if hint == "not_service":
                raise NotService()
            if _is_link_error(e):
                self.mark_gone()
                raise DbGone(type(e).__name__)
            raise
        except (asyncio.TimeoutError, TimeoutError):
            raise DbGone("timeout")
        except Exception as e:
            if _is_link_error(e):
                self.mark_gone()
            raise DbGone(type(e).__name__)

    async def fetch_catalog(self, sql, *args):
        try:
            return await self._pool_fetch(sql, args, CALL_SEC, many=True)
        except asyncpg.PostgresError as e:
            raise DbRefusal(e.sqlstate, getattr(e, "hint", None), type(e).__name__)

    async def call(self, fn, timeout=CALL_SEC, **params):
        """select sentinel.<fn>(name => value, ...) on the pool: the answer as Python. jsonb values go as JSON text."""
        names = list(params)
        sql = "select sentinel." + fn + "(" + ", ".join(n + " => $" + str(i + 1) for i, n in enumerate(names)) + ")"
        args = [json.dumps(v, separators=(",", ":")) if isinstance(v, (dict, list)) else v for v in params.values()]
        try:
            value = await self._pool_fetch(sql, args, timeout)
        except asyncpg.PostgresError as e:
            if e.sqlstate in CONTRACT_STATES:
                if self.on_contract_broken:
                    self.on_contract_broken()
                raise ContractBroken(fn, e.sqlstate, type(e).__name__)
            raise DbRefusal(e.sqlstate, getattr(e, "hint", None), type(e).__name__, _detail(e))
        return _json(value)


# =====================================================================================
# 5. The contract (specification section 3): the functions with the parameters the worker sends. Standard section 5: a
# function or parameter that isn't yet in every database is optional, looked for and used when it is there. db
# 2026-48-20 has neither sys_post_worker_report nor the check-in's v_report, and this build calls neither but to
# send the report with the check-in when the database takes it
# =====================================================================================
# In two parts, as publish has it (architect 2026-49-81 section 2): the base, enough to check in and send a heartbeat,
# and the job. The worker checks in as soon as the base holds; while the job doesn't, its heartbeat says
# contract_missing with the functions, it asks for no work, and it stays starting (standard section 6: a worker that is
# running and knows what is wrong must not look offline).
CONTRACT_BASE = {
    "sys_post_worker_checkin": ("v_worker_type", "v_worker_name", "v_worker_version", "v_address", "v_port",
                                "v_capabilities"),
    "sys_post_worker_heartbeat": ("v_worker_id", "v_status", "v_health"),
}
CONTRACT_JOB = {
    "sys_post_evaluate_claim": ("v_worker_id", "v_limit"),
    "sys_get_policy_definition": ("v_program_id", "v_type", "v_evaluation_id"),
    "sys_post_evaluate_results": ("v_batch_id", "v_attempt", "v_worker_id", "v_stamps", "v_results"),
    "sys_post_evaluate_renew": ("v_batch_id", "v_attempt", "v_worker_id"),
    "sys_post_evaluate_release": ("v_batch_id", "v_attempt", "v_worker_id", "v_outcome", "v_message"),
    "sys_post_policy_compile_mark": ("v_policy_id", "v_version", "v_message"),
}
CONTRACT = dict(CONTRACT_BASE, **CONTRACT_JOB)
CONTRACT_OPTIONAL = {
    "sys_post_worker_checkin": ("v_report",),
    "sys_post_worker_report": ("v_worker_id", "v_report"),
}

_CONTRACT_SQL = """
select p.proname, p.proargnames, p.proargmodes, has_function_privilege(p.oid, 'EXECUTE') as can_run
  from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid = p.pronamespace
 where n.nspname = 'sentinel' and p.proname = any($1::text[])
"""


async def check_contract(db):
    """{base, job, ok, missing (function names), details ('fn', 'fn(v_param)' or 'fn (no execute)'), optional}: base
    when the base holds, job (and ok) when the whole contract does."""
    wanted = sorted(set(CONTRACT) | set(CONTRACT_OPTIONAL))
    rows = await db.fetch_catalog(_CONTRACT_SQL, wanted)
    found = {}
    for r in rows:
        names = list(r["proargnames"] or [])
        modes = list(r["proargmodes"] or [])
        if modes:
            names = [n for n, m in zip(names, modes) if m in ("i", "b", "v")]
        found.setdefault(r["proname"], []).append((set(names), bool(r["can_run"])))
    details = []
    for fn, params in CONTRACT.items():
        if fn not in found:
            details.append(fn)
            continue
        best = None
        for names, can_run in found[fn]:
            miss = [fn + "(" + p + ")" for p in params if p not in names]
            if not can_run:
                miss.append(fn + " (no execute)")
            if best is None or len(miss) < len(best):
                best = miss
        details += best
    optional = {}
    for fn, params in CONTRACT_OPTIONAL.items():
        if fn in CONTRACT:
            for p in params:
                optional[fn + "(" + p + ")"] = fn in found and any(p in names for names, _c in found[fn])
        else:
            optional[fn] = fn in found and any(all(p in names for p in params) and c for names, c in found[fn])
    details = sorted(set(details))
    names = sorted(set(d.split("(")[0].split(" ")[0] for d in details))
    base = not any(d.split("(")[0].split(" ")[0] in CONTRACT_BASE for d in details)
    return {"base": base, "job": base and not details, "ok": base and not details, "missing": names,
            "details": details, "optional": optional}


# =====================================================================================
# 6. A batch
# =====================================================================================
class Release(Exception):
    """Give the batch back: outcome failed, stopping or changed, with a reason for failed."""

    def __init__(self, outcome, why=None, log_code=None):
        super().__init__(outcome)
        self.outcome = outcome
        self.why = why                  # a reason(...) for failed
        self.log_code = log_code or (why["code"] if why else outcome)


class Lost(Exception):
    """not_held: another worker has the batch, or it was written, released or failed. Drop it."""


def batch_facts(obj, data_source):
    """One object of a batch as the library's facts (specification 5.1). The label is never given in this build: no
    key means "labels weren't read"."""
    ents = obj.get("entities")
    if isinstance(ents, list):
        entities = {}
        for e in ents:
            if isinstance(e, dict) and isinstance(e.get("key"), str):
                v = e.get("values")
                entities[e["key"]] = v if (isinstance(v, int) and not isinstance(v, bool)) else None
    else:
        entities = None
    return {
        "key": obj.get("location_id"),
        "entities": entities,
        "location": obj.get("location"),
        "data_estates": obj.get("estates"),
        "data_source": data_source.get("data_source_id"),
        "data_source_country": data_source.get("country"),
        "object_kind": obj.get("kind"),
        "created": obj.get("created"),
        "last_changed": obj.get("last_changed"),
        "last_accessed": obj.get("last_accessed"),
    }


def _epoch(iso):
    try:
        return datetime.fromisoformat(iso).timestamp()
    except (TypeError, ValueError):
        return None


def judge_batch(ans, plans):
    """(entries, counts) for one batch: one entry for each location and each of its programs that has a judge
    entry (specification 5.2). plans: program_id -> [(type, compiled, policies filter or None)]. Pure: runs in a
    thread, touches no state of the service.

    An entry is compact (note 2026-49-64, DB-84 section 6): fired as policy ids in execution order, a fired
    retention policy's period end in period_ends {"<id>": time}, skipped as [id, fact] pairs (fact null behind a
    policy in its chain that doesn't compile). Each is left out when empty, recheck_at when null; the entry is always
    there. An object the library couldn't judge is {program_id, location_id, error} with a code of [a-z0-9_.-]."""
    ds = ans.get("data_source") or {}
    now = ans["now"]
    entries = []
    fired_n = skipped_n = errors = 0
    skipped_items = {}                      # one small pair for every object a policy was skipped on
    for obj in ans.get("objects") or ():
        lid = obj.get("location_id")
        programs = [p for p in (obj.get("programs") or ()) if p in plans]
        if not programs:
            continue
        facts = batch_facts(obj, ds)
        prepared = {}
        for pid in programs:
            entry = {"program_id": pid, "location_id": lid}
            fired, skipped, ends = [], [], None
            rc = rc_e = None
            err = None
            for (ptype, comp, filt) in plans[pid]:
                eng = comp.engine
                o = prepared.get(id(eng))
                if o is None:
                    try:
                        o = eng.prepare(facts)
                    except Exception:
                        o = "facts_invalid"
                    prepared[id(eng)] = o
                if o == "facts_invalid":
                    err = o
                    break
                r = comp.evaluate(o, now)
                if "error" in r:
                    err = r["error"]
                    break
                for f in r["fired"]:
                    fid = f["policy_id"]
                    if filt is None or fid in filt:
                        ret = f.get("retention")
                        end = ret.get("ends") if ret is not None else None
                        fired.append(fid)
                        if end:
                            if ends is None:
                                ends = {}
                            ends[str(fid)] = end
                for sk in r["skipped"]:
                    sid_ = sk["policy_id"]
                    if filt is None or sid_ in filt:
                        k = (sid_, sk["fact"])
                        item = skipped_items.get(k)
                        if item is None:
                            item = skipped_items[k] = [sid_, sk["fact"]]
                        skipped.append(item)
                at = r.get("recheck_at")
                if at is not None:
                    e = _epoch(at)
                    if e is not None and (rc_e is None or e < rc_e):
                        rc, rc_e = at, e
            if err is not None:
                entries.append({"program_id": pid, "location_id": lid,
                                "error": err if ERROR_CODE.match(str(err)) else "judge_failed"})
                errors += 1
                continue
            if fired:
                entry["fired"] = fired
                fired_n += len(fired)
            if ends:
                entry["period_ends"] = ends
            if skipped:
                entry["skipped"] = skipped
                skipped_n += len(skipped)
            if rc is not None:
                entry["recheck_at"] = rc
            entries.append(entry)
    return entries, {"entries": len(entries), "fired": fired_n, "skipped": skipped_n, "errors": errors}


class Batch(object):
    """One batch, from the claim to its write or its release."""

    def __init__(self, svc, ans, claim_ms):
        self.svc = svc
        self.ans = ans
        self.batch_id = int(ans["batch_id"])
        self.attempt = int(ans["attempt"])
        self.feed = ans.get("feed") or "due"
        self.evaluation_id = ans.get("evaluation_id")
        self.objects = len(ans.get("objects") or ())
        self.data_source_id = (ans.get("data_source") or {}).get("data_source_id")
        self.claim_ms = claim_ms
        self.judge_ms = None
        self.write_ms = None
        self.held_since = time.monotonic()   # the claim or the last renewal: the lease runs 5 minutes from then
        self.written = False
        self.writing = False
        self.lost = False
        self.task = None
        self.renew_task = None

    def lease_runs(self):
        return time.monotonic() - self.held_since < LEASE_SEC - 5

    def work_item(self):
        if self.feed == "request":
            return health_item("evaluating_request", {"evaluation_id": self.evaluation_id})
        return health_item("evaluating_due")

    def block(self):
        return {"batch_id": self.batch_id, "attempt": self.attempt, "feed": self.feed,
                "evaluation_id": self.evaluation_id, "data_source_id": self.data_source_id, "objects": self.objects}

    # ---- the lease
    def lease_left(self):
        return LEASE_SEC - (time.monotonic() - self.held_since)

    async def _renew(self):
        """One renewal. True when renewed; on not_held the batch is lost. A lost link raises DbGone to the caller."""
        try:
            await self.svc.db.call("sys_post_evaluate_renew", v_batch_id=self.batch_id, v_attempt=self.attempt,
                                   v_worker_id=self.svc.worker_id)
        except DbRefusal as r:
            if r.hint == "not_held":
                self.lost = True
                log.warning("batch_not_held " + kv(batch=self.batch_id, attempt=self.attempt, at="renew"))
                return False
            log.warning("renew_refused " + kv(batch=self.batch_id, hint=_said(r)))
            return False
        self.held_since = time.monotonic()
        log.info("batch_renewed " + kv(batch=self.batch_id, attempt=self.attempt))
        return True

    async def _renewals(self):
        """Renew 2 minutes after the claim or the last renewal, never while the write is out: the write holds the
        batch in its own transaction, and a renewal waiting behind it would find the batch written."""
        while not self.written and not self.lost:
            wait = max(0.5, RENEW_AFTER_SEC - (time.monotonic() - self.held_since))
            await asyncio.sleep(wait)
            if self.written or self.lost:
                return
            if self.writing:
                await asyncio.sleep(1.0)
                continue
            try:
                if not await self._renew() and not self.lost:
                    await asyncio.sleep(5)
            except (DbGone, ContractBroken):
                await asyncio.sleep(2)

    # ---- the work
    async def run(self):
        svc = self.svc
        outcome = "written"
        try:
            self.renew_task = asyncio.create_task(self._renewals())
            await self._work()
        except Lost:
            outcome = "not_held"
        except Release as r:
            outcome = await self._release(r)
        except asyncio.CancelledError:
            outcome = "cancelled"            # SIGTERM took longer than 30 seconds: shutdown releases it as stopping
            raise
        except NotService:
            svc.fatal("not_service")
            outcome = "kept"
        except Exception as e:
            log.error("batch_failed " + kv(batch=self.batch_id, where=where(e)))
            outcome = await self._release(Release("failed", reason("unexpected", {"reason": type(e).__name__})))
        finally:
            if self.renew_task is not None:
                self.renew_task.cancel()
            if outcome != "cancelled":
                svc.batch_ended(self, outcome)

    async def _work(self):
        svc = self.svc
        ans = self.ans
        if not ans.get("now"):
            raise Release("failed", reason("batch_unreadable", {"code": "now_missing"}))
        if not isinstance(ans.get("data_source"), dict):
            raise Release("failed", reason("batch_unreadable", {"code": "data_source_missing"}))
        if not isinstance(ans.get("objects"), list):
            raise Release("failed", reason("batch_unreadable", {"code": "objects_missing"}))
        judge = ans.get("judge")
        if not isinstance(judge, list):
            raise Release("failed", reason("batch_unreadable", {"code": "judge_missing"}))

        # 1. the definitions, compiled or taken from what is kept
        plans, stamps = {}, []
        for j in judge:
            pid, ptype, stamp = int(j["program_id"]), str(j["type"]), j.get("stamp")
            comp = await svc.definition(pid, ptype, stamp, self.evaluation_id if self.feed == "request" else None)
            pol = j.get("policies")
            filt = frozenset(int(x) for x in pol) if isinstance(pol, list) else None
            plans.setdefault(pid, []).append((ptype, comp, filt))
            nc = [n["policy_id"] for n in comp.report["not_compiled"]]
            if filt is not None:
                nc = [x for x in nc if x in filt]
            st = {"program_id": pid, "type": ptype, "stamp": stamp}
            if nc:
                st["not_compiled"] = nc
            stamps.append(st)
        if self.lost:
            raise Lost()

        # 2. judge, off the event loop so the endpoints and the heartbeat go on
        t0 = time.monotonic()
        entries, counts = await asyncio.to_thread(judge_batch, ans, plans)
        self.judge_ms = ms(t0)
        if self.lost:
            raise Lost()

        # 3. write; after a lost link, again once reconnected while the lease runs
        t0 = time.monotonic()
        while True:
            if not self.lease_runs():
                log.warning("batch_lease_ran_out " + kv(batch=self.batch_id, attempt=self.attempt))
                raise Lost()
            try:
                # the write takes time inside the lease, about 30 s under 300 policies (DB-84 section 7): with less
                # than a minute of it left, renew first
                if self.lease_left() < RENEW_BEFORE_WRITE_SEC:
                    await self._renew()
                    if self.lost:
                        raise Lost()
                self.writing = True
                try:
                    answer = await svc.db.call("sys_post_evaluate_results", timeout=BATCH_CALL_SEC,
                                               v_batch_id=self.batch_id, v_attempt=self.attempt,
                                               v_worker_id=svc.worker_id, v_stamps=stamps, v_results=entries)
                finally:
                    self.writing = False
                break
            except DbRefusal as r:
                if r.hint == "not_held":
                    log.warning("batch_not_held " + kv(batch=self.batch_id, attempt=self.attempt, at="write"))
                    raise Lost()
                if r.hint == "results_invalid":
                    codes = _problem_codes(r.detail)
                    log.error("results_invalid " + kv(batch=self.batch_id, attempt=self.attempt,
                                                      codes=codes or "-"))
                    raise Release("failed", reason("results_invalid", {"codes": codes or "unknown"}))
                raise Release("failed", reason("unexpected", {"reason": _said(r)}))
            except (DbGone, ContractBroken):
                back = await svc.wait_connected()
                if not back and (svc.stopping or svc.fatal_reason is not None):
                    raise Lost()             # kept: its lease runs out and the batch is offered again
        self.write_ms = ms(t0)
        self.written = True
        a = answer if isinstance(answer, dict) else {}
        svc.note_written(self, counts)
        log.info("batch_written " + kv(batch=self.batch_id, attempt=self.attempt, feed=self.feed,
                                       data_source=self.data_source_id, objects=self.objects,
                                       entries=counts["entries"], fired=counts["fired"], skipped=counts["skipped"],
                                       errors=counts["errors"], written=a.get("written", "-"),
                                       stale=a.get("stale", "-"), cleared=a.get("cleared", "-"),
                                       still_due=a.get("still_due", "-"), closed=str(bool(a.get("closed"))).lower(),
                                       claim_ms=self.claim_ms, judge_ms=self.judge_ms, write_ms=self.write_ms))

    async def _release(self, r):
        """Give the batch back. A refusal as not_held means it is no longer ours: nothing more to do."""
        svc = self.svc
        msg = r.why["text"] if (r.why and r.outcome == "failed") else None
        for attempt in range(3):
            try:
                await svc.db.call("sys_post_evaluate_release", v_batch_id=self.batch_id, v_attempt=self.attempt,
                                  v_worker_id=svc.worker_id, v_outcome=r.outcome, v_message=msg)
                log.info("batch_released " + kv(batch=self.batch_id, attempt=self.attempt, outcome=r.outcome,
                                                code=r.log_code))
                return r.outcome
            except DbRefusal as x:
                if x.hint == "not_held":
                    log.warning("batch_not_held " + kv(batch=self.batch_id, attempt=self.attempt, at="release"))
                    return "not_held"
                log.error("release_refused " + kv(batch=self.batch_id, hint=_said(x)))
                return "kept"
            except (DbGone, ContractBroken):
                if svc.stopping:
                    return "kept"            # its lease runs out and the batch is offered again
                await svc.wait_connected(timeout=30)
        return "kept"


def _problem_codes(detail):
    """results_invalid's problems as 'code:count' pairs, the database's codes only."""
    probs = detail.get("problems") if isinstance(detail, dict) else None
    if not isinstance(probs, list):
        return ""
    counts = {}
    for p in probs:
        c = p.get("code") if isinstance(p, dict) else None
        if isinstance(c, str) and c.replace("_", "").isalnum() and len(c) <= 40:
            counts[c] = counts.get(c, 0) + 1
    return ",".join(k + ":" + str(v) for k, v in sorted(counts.items()))


# =====================================================================================
# 7. The service
# =====================================================================================
def zone_for(name):
    """The tzinfo for an installation's time zone name; None when this image doesn't know it."""
    if name in (None, "", "UTC"):
        return timezone.utc
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception:
        return None


class Service(object):

    def __init__(self, settings, db=None, report=None):
        self.s = settings
        self.report = report
        self.checkin_report = False
        self.db = db if db is not None else Database(settings)
        self.db.on_contract_broken = self.contract_broke
        self.worker_id = None
        self.status_word = "starting"
        self.contract = {"base": False, "job": False, "ok": False, "missing": [], "details": [], "checked_at": None}
        self.batch = None
        self.stopping = False
        self.fatal_reason = None
        self.started_at = datetime.now(timezone.utc)
        self.last_heartbeat = None
        self.health_sent = None
        self.engines = {}                     # time zone name -> PolicyEngine (specification 2.1)
        self.definitions = OrderedDict()      # (program, type, stamp) -> CompiledDefinition, least recently used first
        self.marked = set()                   # (policy, version) whose compile mark this process has cleared
        self.counts = {"batches": 0, "objects": 0, "released": {"failed": 0, "stopping": 0, "changed": 0},
                       "not_held": 0, "kept": 0, "compiles": 0}
        self.last_batch = None
        self.asks = {"count": 0, "last_ask": None, "last_answer": None}
        self._wake = asyncio.Event()
        self._task = None
        self._ask_task = None
        self._contract_due = 0.0
        self._extra_checks = []
        self._heartbeat_due = 0.0
        self._ping_due = 0.0
        self._exit_hook = None

    # ---- state
    @property
    def ready(self):
        return (self.db.connected and self.worker_id is not None and self.contract["job"] and not self.stopping
                and self.fatal_reason is None)

    def ready_step(self):
        if self.stopping:
            return "stopping"
        if not self.db.connected:
            return "reconnecting" if self.worker_id is not None else "connecting"
        if not self.contract["job"]:
            return "contract_missing" if self.contract["checked_at"] else "checking_contract"
        if self.worker_id is None:
            return "checking_in"
        return "ready"

    def health(self):
        if self.ready:
            problem = None
        elif self.stopping:
            problem = health_item("stopping")
        elif self.contract["checked_at"] and not self.contract["job"]:
            problem = health_item("contract_missing", {"missing": self.contract["missing"]})
        elif self.worker_id is not None and not self.db.connected:
            problem = health_item("reconnecting")
        else:
            problem = health_item("starting")
        b = self.batch
        work = b.work_item() if b is not None else health_item("idle")
        detail = {"last_ask": self.asks["last_ask"], "batches": self.counts["batches"], "objects": self.counts["objects"],
                  "last_batch": self.last_batch, "definitions": len(self.definitions), "library": L.VERSION}
        return {"ready": self.ready, "problem": problem, "work": work, "detail": detail}

    def status(self):
        b = self.batch
        return {
            "worker": {"name": self.s.service, "id": self.worker_id, "version": __version__, "library": L.VERSION,
                       "status": self.status_word, "started_at": self.started_at.isoformat(), "step": self.ready_step()},
            "database": {"connected": self.db.connected,
                         "contract": {"ok": self.contract["ok"], "missing": self.contract["missing"],
                                      "details": self.contract["details"], "checked_at": self.contract["checked_at"]},
                         "last_heartbeat": self.last_heartbeat, "health_sent": self.health_sent},
            "batch": b.block() if b is not None else None,
            "asks": {"count": self.asks["count"], "last_ask": self.asks["last_ask"],
                     "last_answer": self.asks["last_answer"], "poll_sec": self.s.poll_sec, "limit": self.s.batch},
            "evaluate": {"since_start": {"batches": self.counts["batches"], "objects": self.counts["objects"],
                                         "released": dict(self.counts["released"]), "not_held": self.counts["not_held"],
                                         "kept": self.counts["kept"], "compiles": self.counts["compiles"]},
                         "last_batch": self.last_batch, "definitions": len(self.definitions),
                         "time_zones": sorted(self.engines)},
            "health": self.health(),
        }

    def capabilities(self):
        """From the library's constants, never by hand (specification section 3)."""
        return {"evaluate": {"types": list(L.TYPES_JUDGED), "library": L.VERSION}}

    def wake(self):
        self._wake.set()

    def fatal(self, why):
        if self.fatal_reason is None:
            self.fatal_reason = why
            log.error("fatal " + kv(why=why))
            if self._exit_hook:
                self._exit_hook(1)

    def contract_broke(self):
        now = time.monotonic()
        self._contract_due = 0.0
        self._extra_checks = [now + d for d in CONTRACT_AFTER_BREAK]
        self.wake()

    def worker_gone(self):
        if self.worker_id is not None:
            log.warning("worker_not_found")
        self.worker_id = None
        self.wake()

    async def wait_connected(self, timeout=None):
        """Wait for the link to come back (the supervisor reconnects), or the timeout."""
        self.wake()
        end = None if timeout is None else time.monotonic() + timeout
        while not self.ready and self.fatal_reason is None:
            if end is not None and time.monotonic() >= end:
                return False
            if self.stopping and not self.db.connected:
                return False
            await asyncio.sleep(0.2)
        return self.ready

    # ---- life
    async def start(self):
        log.info("evaluate_start " + kv(version=__version__, library=L.VERSION, python=sys.version.split()[0],
                                        standard=STANDARD, platform=_platform()))
        self._task = asyncio.create_task(self._supervise())
        self._ask_task = asyncio.create_task(self._ask_loop())

    async def _supervise(self):
        backoff = 1.0
        first = True
        while self.fatal_reason is None and not self.stopping:
            try:
                if not self.db.connected:
                    try:
                        await self.db.connect()
                    except DbGone as e:
                        log.warning("db_connect_failed " + kv(why=str(e) or "-", retry_sec=int(backoff)))
                        await self._sleep(backoff)
                        backoff = min(backoff * 2, RECONNECT_MAX_SEC)
                        continue
                    backoff = 1.0
                    log.info("db_connected " + kv(first=str(first).lower()))
                    if not first:
                        now = time.monotonic()
                        self._extra_checks = [now + d for d in CONTRACT_AFTER_BREAK]
                    first = False
                    await self._check_contract()
                    if self.contract["base"]:
                        if self.worker_id is None:
                            await self._checkin()
                        await self._heartbeat()
                now = time.monotonic()
                if now >= self._contract_due or (self._extra_checks and now >= self._extra_checks[0]):
                    while self._extra_checks and now >= self._extra_checks[0]:
                        self._extra_checks.pop(0)
                    await self._check_contract()
                if self.worker_id is None and self.contract["base"]:
                    await self._checkin()
                if now >= self._heartbeat_due and self.worker_id is not None:
                    await self._heartbeat()
                if now >= self._ping_due:
                    self._ping_due = now + PING_SEC
                    await self.db.ping()
            except NotService:
                self.fatal("not_service")
                return
            except (DbGone, ContractBroken):
                pass
            except Exception as e:
                log.error("supervise " + kv(where=where(e)))
            await self._sleep(1.0)

    async def _sleep(self, sec):
        try:
            await asyncio.wait_for(self._wake.wait(), sec)
        except (asyncio.TimeoutError, TimeoutError):
            pass
        self._wake.clear()

    async def _check_contract(self):
        self._contract_due = time.monotonic() + CONTRACT_SEC
        res = await check_contract(self.db)
        self.checkin_report = bool(res["optional"].get("sys_post_worker_checkin(v_report)"))
        changed = res["details"] != self.contract["details"] or self.contract["checked_at"] is None
        self.contract.update(base=res["base"], job=res["job"], ok=res["job"], missing=res["missing"],
                             details=res["details"], checked_at=now_iso())
        if changed:
            if res["details"]:
                log.error("contract_missing " + kv(n=len(res["details"])) + " missing=" + ",".join(res["details"]))
                now = time.monotonic()
                self._extra_checks = [now + d for d in CONTRACT_AFTER_BREAK]
            else:
                log.info("contract_ok")
            self._heartbeat_due = 0.0

    async def _checkin(self):
        extra = {"v_report": self.report} if (self.checkin_report and self.report) else {}
        ans = await self.db.call("sys_post_worker_checkin", v_worker_type=WORKER_TYPE, v_worker_name=self.s.service,
                                 v_worker_version=__version__, v_address=self.s.address, v_port=self.s.port,
                                 v_capabilities=self.capabilities(), **extra)
        self.worker_id = int(ans["worker_id"])
        log.info("checked_in " + kv(worker_id=self.worker_id, version=__version__, library=L.VERSION))
        self._heartbeat_due = 0.0

    async def _heartbeat(self, again=True):
        self._heartbeat_due = time.monotonic() + HEARTBEAT_SEC
        if self.worker_id is None:
            return
        h = self.health()
        try:
            await self.db.call("sys_post_worker_heartbeat", v_worker_id=self.worker_id, v_status=self.status_word,
                               v_health=h)
        except DbRefusal as r:
            if r.hint == "worker_not_found" and again:
                self.worker_gone()
                await self._checkin()
                return await self._heartbeat(again=False)
            if r.hint == "health_invalid":
                log.error("health_invalid")
                await self.db.call("sys_post_worker_heartbeat", v_worker_id=self.worker_id, v_status=self.status_word,
                                   v_health=None)
                h = None
            else:
                raise
        self.last_heartbeat = now_iso()
        self.health_sent = h

    # ---- definitions (specification section 4, steps 3 and 4)
    def engine_for(self, time_zone):
        name = time_zone or "UTC"
        eng = self.engines.get(name)
        if eng is None:
            tz = zone_for(name)
            if tz is None:
                return None
            eng = L.PolicyEngine(tz, name)
            self.engines[name] = eng
        return eng

    async def definition(self, program_id, ptype, stamp, evaluation_id):
        key = (program_id, ptype, stamp)
        comp = self.definitions.get(key)
        if comp is not None:
            self.definitions.move_to_end(key)
            return comp
        t0 = time.monotonic()
        try:
            d = await self.db.call("sys_get_policy_definition", timeout=BATCH_CALL_SEC, v_program_id=program_id,
                                   v_type=ptype, v_evaluation_id=evaluation_id)
        except DbRefusal as r:
            # evaluation_not_running: the request isn't that program's and type's (DB-84 section 5)
            raise Release("failed", reason("definition_unusable", {"program_id": program_id, "type": ptype,
                                                                   "code": _said(r)}))
        if not isinstance(d, dict):
            raise Release("failed", reason("definition_unusable", {"program_id": program_id, "type": ptype,
                                                                   "code": "definition_invalid"}))
        if d.get("stamp") != stamp:
            log.info("definition_changed " + kv(program=program_id, type=ptype))
            raise Release("changed")
        eng = self.engine_for(d.get("time_zone"))
        if eng is None:
            raise Release("failed", reason("definition_unusable", {"program_id": program_id, "type": ptype,
                                                                   "code": "time_zone_unknown"}))
        try:
            comp = eng.compile(d)
        except L.DefinitionError as e:
            raise Release("failed", reason("definition_unusable", {"program_id": program_id, "type": ptype,
                                                                   "code": e.code}))
        self.counts["compiles"] += 1
        rep = comp.report
        log.info("compiled " + kv(program=program_id, type=ptype, compiled=len(rep["compiled"]),
                                  not_compiled=len(rep["not_compiled"]), ms=ms(t0)))
        await self._compile_marks(rep)
        self.definitions[key] = comp
        while len(self.definitions) > DEFINITIONS_KEPT:
            self.definitions.popitem(last=False)
        return comp

    async def _compile_marks(self, rep):
        """A mark for each policy that didn't compile, with the library's sentence; a null mark the first time this
        process compiles a version that did (a version's document never changes, so once is enough)."""
        for n in rep["not_compiled"]:
            try:
                await self.db.call("sys_post_policy_compile_mark", v_policy_id=n["policy_id"], v_version=n["version"],
                                   v_message=n["message"])
                self.marked.discard((n["policy_id"], n["version"]))
            except DbRefusal as r:
                log.warning("compile_mark_refused " + kv(policy=n["policy_id"], hint=_said(r)))
        for c in rep["compiled"]:
            k = (c["policy_id"], c["version"])
            if k in self.marked:
                continue
            try:
                await self.db.call("sys_post_policy_compile_mark", v_policy_id=c["policy_id"], v_version=c["version"],
                                   v_message=None)
                self.marked.add(k)
            except DbRefusal as r:
                log.warning("compile_mark_refused " + kv(policy=c["policy_id"], hint=_said(r)))

    # ---- batches
    def note_written(self, b, counts):
        self.counts["batches"] += 1
        self.counts["objects"] += b.objects
        self.last_batch = {"feed": b.feed, "objects": b.objects, "claim_ms": b.claim_ms, "judge_ms": b.judge_ms,
                           "write_ms": b.write_ms}

    def batch_ended(self, b, outcome):
        if outcome in self.counts["released"]:
            self.counts["released"][outcome] += 1
        elif outcome == "not_held":
            self.counts["not_held"] += 1
        elif outcome == "kept":
            self.counts["kept"] += 1
        if self.batch is b:
            self.batch = None
        self._heartbeat_due = 0.0

    def can_ask(self):
        return self.ready and self.batch is None

    async def _ask_loop(self):
        """Claim; with a batch, judge and write it, then claim again at once; with nothing claimed, wait DS_POLL_SEC,
        varied by up to a fifth either way."""
        while self.fatal_reason is None and not self.stopping:
            claimed = False
            if self.can_ask():
                if self.status_word == "starting":
                    # active when it first asks for work, not at check-in: a worker that can't work yet stays starting
                    # (architect 2026-49-81 section 2). Nothing is held between processes, so nothing to read first
                    self.status_word = "active"
                    log.info("active " + kv(worker_id=self.worker_id))
                    self._heartbeat_due = 0.0
                    self._wake.set()
                try:
                    claimed = await self.ask()
                except NotService:
                    self.fatal("not_service")
                    return
                except Exception as e:
                    log.error("ask " + kv(where=where(e)))
            if claimed:
                b = self.batch
                if b is not None and b.task is not None:
                    try:
                        await asyncio.shield(b.task)
                    except asyncio.CancelledError:
                        if self.stopping:
                            return
                    except Exception:
                        pass
                continue
            wait = self.s.poll_sec * random.uniform(1.0 - POLL_JITTER, 1.0 + POLL_JITTER)
            await asyncio.sleep(wait)

    async def ask(self):
        """One claim. True when a batch was taken (and its task started)."""
        t0 = time.monotonic()
        try:
            ans = await self.db.call("sys_post_evaluate_claim", timeout=BATCH_CALL_SEC, v_worker_id=self.worker_id,
                                     v_limit=self.s.batch)
        except DbGone:
            self.wake()
            return False
        except ContractBroken:
            return False
        except DbRefusal as r:
            self.asks["count"] += 1
            self.asks["last_ask"] = now_iso()
            self.asks["last_answer"] = _said(r)
            if r.hint == "worker_not_found":
                self.worker_gone()
            else:
                log.warning("ask_refused " + kv(hint=_said(r)))
            return False
        claim_ms = ms(t0)
        self.asks["count"] += 1
        self.asks["last_ask"] = now_iso()
        if not isinstance(ans, dict) or not ans.get("claimed"):
            self.asks["last_answer"] = "nothing"
            return False
        self.asks["last_answer"] = "claimed"
        try:
            b = Batch(self, ans, claim_ms)
        except (KeyError, TypeError, ValueError):
            log.error("ask_answer " + kv(kind="claimed_without_ids"))
            return False
        if self.stopping:
            await b._release(Release("stopping"))
            return False
        self.batch = b
        self._heartbeat_due = 0.0
        b.task = asyncio.create_task(b.run())
        return True

    # ---- SIGTERM (specification section 4)
    async def shutdown(self):
        if self.stopping:
            return
        self.stopping = True
        self.status_word = "stopping"
        log.info("stopping")
        try:
            await asyncio.wait_for(self._heartbeat(), 5)
        except Exception:
            pass
        b = self.batch
        if b is not None and b.task is not None and not b.task.done():
            try:
                await asyncio.wait_for(asyncio.shield(b.task), SHUTDOWN_BATCH_SEC)
            except (asyncio.TimeoutError, TimeoutError):
                b.task.cancel()
                try:
                    await b.task
                except BaseException:
                    pass
                if not b.written and not b.lost:
                    out = await b._release(Release("stopping"))
                    self.batch_ended(b, out)
            except Exception:
                pass
        for t in (self._ask_task, self._task):
            if t is not None:
                t.cancel()
        await self.db.close()
        log.info("stopped")


# =====================================================================================
# 8. Endpoints
# =====================================================================================
def create_app(settings, report=None):
    app = Quart(__name__)
    svc = Service(settings, report=report)
    app.config["service"] = svc

    @app.before_serving
    async def _start():
        await svc.start()

    @app.after_serving
    async def _stop():
        await svc.shutdown()

    @app.errorhandler(Exception)
    async def failed(e):
        code = getattr(e, "code", None)
        if isinstance(code, int) and 400 <= code < 500:
            return jsonify({"error": type(e).__name__}), code
        log.error("endpoint " + kv(where=where(e)))
        return jsonify({"error": "internal"}), 500

    @app.get("/health")
    async def health():
        return jsonify({"up": True}), 200

    @app.get("/ready")
    async def ready():
        if svc.ready:
            return jsonify({"ready": True, "step": "ready"}), 200
        return jsonify({"ready": False, "step": svc.ready_step()}), 503

    @app.get("/status")
    async def status():
        return jsonify(svc.status()), 200

    # Nothing calls a worker: no /run, no /stop. It asks for its batches.
    return app


# =====================================================================================
# 9. main
# =====================================================================================
def main():
    report, lines = build_report()
    setup_logging()
    for line in lines:                                       # the report first, before the settings are checked
        report_log.info(line)
    try:
        settings = Settings()
    except SettingsError as e:
        report_log.error("settings_invalid " + e.variable + ": " + e.why)
        logging.shutdown()
        os._exit(2)
    report_log.info("settings_ok")

    import uvicorn

    app = create_app(settings, report)
    svc = app.config["service"]
    exit_code = {"code": 0}

    class Server(uvicorn.Server):
        """SIGTERM winds the work down first, then lets uvicorn stop."""

        def handle_exit(self, sig, frame):
            if self.should_exit:
                self.force_exit = True
                return
            if getattr(self, "_winding", False):
                return
            self._winding = True
            loop = self._ds_loop

            def begin():
                async def wind():
                    try:
                        await asyncio.wait_for(svc.shutdown(), SHUTDOWN_SEC)
                    except Exception:
                        pass
                    finally:
                        self.should_exit = True
                asyncio.ensure_future(wind())
            loop.call_soon_threadsafe(begin)

    config = uvicorn.Config(app, host="0.0.0.0", port=settings.port, log_level="warning",
                            access_log=False, lifespan="on")
    server = Server(config)

    def exit_hook(code):
        exit_code["code"] = code
        server.should_exit = True

    svc._exit_hook = exit_hook

    async def serve():
        server._ds_loop = asyncio.get_running_loop()
        await server.serve()

    try:
        asyncio.run(serve())
    except BaseException as e:                                # never a traceback in the log
        if not isinstance(e, (KeyboardInterrupt, SystemExit)):
            log.error("main " + kv(where=where(e)))
            exit_code["code"] = exit_code["code"] or 1
    logging.shutdown()
    os._exit(exit_code["code"])


if __name__ == "__main__":
    main()
