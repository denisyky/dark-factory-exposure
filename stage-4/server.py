#!/usr/bin/env python3
"""Exposure stage-4 HTTP service.

Tracks what deployments run across several ecosystems, which advisories expose
them over time, accepted risk, freezes, yanks, and plans upgrades. Python
standard library only. State is persisted atomically to a JSON file so that
every response already sent stays true across an abrupt restart.
"""

import bisect
import copy
import heapq
import json
import os
import re
import sys
import threading
from functools import cmp_to_key
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
_NUM_S = r"(?:0|[1-9][0-9]{0,8})"
NUM_RE = re.compile(r"^" + _NUM_S + r"$")
PLAIN_RE = re.compile(
    r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
WREN_RE = re.compile(
    r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
    r"(?:-([0-9A-Za-z\-]+(?:\.[0-9A-Za-z\-]+)*))?"
    r"(?:\+([0-9A-Za-z\-]+(?:\.[0-9A-Za-z\-]+)*))?$")
HERON_RE = re.compile(
    r"^(?:(" + _NUM_S + r")!)?(" + _NUM_S + r"(?:\." + _NUM_S + r"){0,4})"
    r"((?:(?:a|b|rc)" + _NUM_S + r")|(?:\.(?:post|dev)" + _NUM_S + r"))?$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")

CRANE_PART_RE = re.compile(r"^[0-9A-Za-z.+~]+$")

FORMAT = "exposure-stage4"
FORMAT_VERSION = 4
STAGE3_FORMAT = "exposure-stage3"
STAGE2_FORMAT = "exposure-stage2"
STAGE1_FORMAT = "exposure-stage1"

STATE_KEYS = {
    "day", "seq", "teams", "tokens", "all_tokens", "deployments", "releases",
    "advisories", "plans", "idem", "freezes", "acceptances", "accepted_days",
    "import_floor", "scan_floor", "baselines",
}

_PARSE_CACHE = {}


class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def vfail(message="invalid request"):
    return ApiError(422, "validation_failed", message)


def _cmp(a, b):
    return (a > b) - (a < b)


def is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def is_str(x):
    return isinstance(x, str)


def check_obj(obj, allowed):
    if not isinstance(obj, dict):
        raise vfail("expected an object")
    for k in obj:
        if k not in allowed:
            raise vfail("unknown field: %s" % k)


def check_required(obj, names):
    for n in names:
        if n not in obj:
            raise vfail("missing field: %s" % n)


def pkgkey(ecosystem, package):
    return ecosystem + "|" + package


def split_pkgkey(key):
    eco, name = key.split("|", 1)
    return eco, name


def valid_name(s):
    return is_str(s) and NAME_RE.match(s) is not None


def valid_id(s):
    return is_str(s) and ID_RE.match(s) is not None


def require_id(s, what="id"):
    if not valid_id(s):
        raise vfail("invalid %s" % what)
    return s


def require_name(s):
    if not valid_name(s):
        raise vfail("invalid package name")
    return s


def require_ecosystem(obj):
    if "ecosystem" not in obj:
        return "plain"
    e = obj["ecosystem"]
    if not is_str(e) or e not in ECOSYSTEMS:
        raise vfail("invalid ecosystem")
    return e


def require_day(x):
    if not is_int(x) or x < 0:
        raise vfail("day must be an integer >= 0")
    return x


def require_int_range(x, lo, hi, what):
    if not is_int(x) or x < lo or x > hi:
        raise vfail("%s out of range" % what)
    return x


def require_windows(x):
    if not isinstance(x, list) or len(x) == 0:
        raise vfail("windows must be a non-empty list")
    seen = set()
    out = []
    for w in x:
        if not is_int(w) or w < 0 or w > 6:
            raise vfail("window out of range")
        if w in seen:
            raise vfail("duplicate window")
        seen.add(w)
        out.append(w)
    return out


# ---------------------------------------------------------------------------
# Versions: per-ecosystem syntax and order
# ---------------------------------------------------------------------------

def _digit_runs_ok(s):
    run = 0
    for ch in s:
        if "0" <= ch <= "9":
            run += 1
            if run > 9:
                return False
        else:
            run = 0
    return True


def _parse_plain(s):
    m = PLAIN_RE.match(s)
    if not m:
        raise vfail("invalid version")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _parse_wren(s):
    m = WREN_RE.match(s)
    if not m:
        raise vfail("invalid version")
    major = int(m.group(1))
    minor = int(m.group(2))
    patch = int(m.group(3))
    pre = m.group(4)
    if pre is None:
        return (major, minor, patch, 1, ())
    ident_items = []
    for ident in pre.split("."):
        if ident.isdigit():
            if NUM_RE.match(ident) is None:
                raise vfail("invalid pre-release identifier")
            ident_items.append((1, int(ident)))
        else:
            ident_items.append((0, ident))
    return (major, minor, patch, 0, tuple(ident_items))


def _parse_heron(s):
    m = HERON_RE.match(s)
    if not m:
        raise vfail("invalid version")
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    release = tuple(int(p) for p in m.group(2).split("."))
    padded = release + (0,) * (5 - len(release))
    suffix = m.group(3)
    if suffix is None:
        return (epoch, padded, 4, 0)
    if suffix[0] == ".":
        if suffix.startswith(".post"):
            return (epoch, padded, 5, int(suffix[5:]))
        return (epoch, padded, 0, int(suffix[4:]))  # .dev
    m2 = re.match(r"^(a|b|rc)([0-9]+)$", suffix)
    kind = m2.group(1)
    num = int(m2.group(2))
    rank = {"a": 1, "b": 2, "rc": 3}[kind]
    return (epoch, padded, rank, num)


def _parse_crane(s):
    epoch = 0
    rest = s
    m = re.match(r"^(0|[1-9][0-9]{0,8}):", rest)
    if m:
        epoch = int(m.group(1))
        rest = rest[m.end():]
    if "-" in rest:
        up, rev = rest.split("-", 1)
        if "-" in rev:
            raise vfail("invalid version")
        if rev == "":
            raise vfail("invalid version")
    else:
        up, rev = rest, "0"
    if up == "" or not ("0" <= up[0] <= "9"):
        raise vfail("invalid version")
    for part in (up, rev):
        if CRANE_PART_RE.match(part) is None:
            raise vfail("invalid version")
        if not _digit_runs_ok(part):
            raise vfail("invalid version")
    return (epoch, up, rev)


def parse_version(ecosystem, s):
    if not is_str(s) or len(s) > 64:
        raise vfail("invalid version")
    key = (ecosystem, s)
    cached = _PARSE_CACHE.get(key)
    if cached is not None:
        return cached
    if ecosystem == "plain":
        p = _parse_plain(s)
    elif ecosystem == "wren":
        p = _parse_wren(s)
    elif ecosystem == "heron":
        p = _parse_heron(s)
    elif ecosystem == "crane":
        p = _parse_crane(s)
    else:
        raise vfail("invalid ecosystem")
    _PARSE_CACHE[key] = p
    return p


def _split_runs(s):
    runs = []
    i = 0
    n = len(s)
    while True:
        j = i
        while j < n and not ("0" <= s[j] <= "9"):
            j += 1
        runs.append((False, s[i:j]))
        i = j
        j = i
        while j < n and ("0" <= s[j] <= "9"):
            j += 1
        runs.append((True, s[i:j]))
        i = j
        if i >= n:
            break
    return runs


def _nd_tokens(s):
    toks = []
    for ch in s:
        if ch == "~":
            toks.append((0,))
        elif ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
            toks.append((2, ch))
        elif ch == ".":
            toks.append((3,))
        elif ch == "+":
            toks.append((4,))
        else:
            toks.append((2, ch))
    toks.append((1,))  # end of run
    return toks


def _cmp_part(a, b):
    ra = _split_runs(a)
    rb = _split_runs(b)
    n = max(len(ra), len(rb))
    for k in range(n):
        is_digit = (k % 2 == 1)
        if k < len(ra):
            ta, va = ra[k]
        else:
            ta, va = is_digit, ""
        if k < len(rb):
            tb, vb = rb[k]
        else:
            tb, vb = is_digit, ""
        if is_digit:
            c = _cmp(int(va) if va else 0, int(vb) if vb else 0)
        else:
            c = _cmp(_nd_tokens(va), _nd_tokens(vb))
        if c:
            return c
    return 0


def cmp_parsed(ecosystem, a, b):
    if ecosystem == "crane":
        c = _cmp(a[0], b[0])
        if c:
            return c
        c = _cmp_part(a[1], b[1])
        if c:
            return c
        return _cmp_part(a[2], b[2])
    return _cmp(a, b)


def version_sorter(ecosystem):
    return cmp_to_key(lambda a, b: cmp_parsed(ecosystem, a[0], b[0]))


def cmp_version(ecosystem, a_text, b_text):
    return cmp_parsed(ecosystem, parse_version(ecosystem, a_text),
                      parse_version(ecosystem, b_text))


def version_eq(ecosystem, a_text, b_text):
    return cmp_version(ecosystem, a_text, b_text) == 0


def require_ranges(ecosystem, x, allow_empty=False):
    if not isinstance(x, list) or (len(x) < 1 and not allow_empty) \
            or len(x) > 10:
        raise vfail("ranges must hold 1 to 10 entries")
    out = []
    for r in x:
        check_obj(r, {"introduced", "fixed"})
        check_required(r, {"introduced", "fixed"})
        intro = r["introduced"]
        fixed = r["fixed"]
        if intro is not None:
            parse_version(ecosystem, intro)
        if fixed is not None:
            parse_version(ecosystem, fixed)
        if intro is not None and fixed is not None:
            if cmp_parsed(ecosystem, parse_version(ecosystem, intro),
                          parse_version(ecosystem, fixed)) >= 0:
                raise vfail("introduced must be older than fixed")
        out.append({"introduced": intro, "fixed": fixed})
    return out


def require_range(ecosystem, r):
    check_obj(r, {"introduced", "fixed"})
    check_required(r, {"introduced", "fixed"})
    intro = r["introduced"]
    fixed = r["fixed"]
    if intro is not None:
        parse_version(ecosystem, intro)
    if fixed is not None:
        parse_version(ecosystem, fixed)
    if intro is not None and fixed is not None:
        if cmp_parsed(ecosystem, parse_version(ecosystem, intro),
                      parse_version(ecosystem, fixed)) >= 0:
            raise vfail("introduced must be older than fixed")
    return {"introduced": intro, "fixed": fixed}


def require_requires(ecosystem, own_package, x):
    if not isinstance(x, list) or len(x) > 10:
        raise vfail("requires must hold at most 10 entries")
    seen = set()
    out = []
    for req in x:
        check_obj(req, {"package", "range"})
        check_required(req, {"package", "range"})
        name = require_name(req["package"])
        if name == own_package:
            raise vfail("package cannot require itself")
        if name in seen:
            raise vfail("duplicate requirement")
        seen.add(name)
        rng = require_range(ecosystem, req["range"])
        out.append({"package": name, "range": rng})
    return out


def version_in_range(ecosystem, version_text, rng):
    vp = parse_version(ecosystem, version_text)
    intro = rng["introduced"]
    fixed = rng["fixed"]
    if intro is not None and cmp_parsed(
            ecosystem, vp, parse_version(ecosystem, intro)) < 0:
        return False
    if fixed is not None and cmp_parsed(
            ecosystem, vp, parse_version(ecosystem, fixed)) >= 0:
        return False
    return True


def in_ranges(ecosystem, version_text, ranges):
    vp = parse_version(ecosystem, version_text)
    for rng in ranges:
        intro = rng["introduced"]
        fixed = rng["fixed"]
        if intro is not None and cmp_parsed(
                ecosystem, vp, parse_version(ecosystem, intro)) < 0:
            continue
        if fixed is not None and cmp_parsed(
                ecosystem, vp, parse_version(ecosystem, fixed)) >= 0:
            continue
        return True
    return False


def fix_bucket(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------

def empty_state():
    return {
        "day": 0,
        "seq": 0,
        "teams": {},
        "tokens": {},
        "all_tokens": [],
        "deployments": {},
        "releases": {},
        "advisories": {},
        "plans": {},
        "idem": {},
        "freezes": [],
        "acceptances": [],
        "accepted_days": [],
        "import_floor": None,
        "scan_floor": None,
        "baselines": [],
    }


class Service:
    def __init__(self, state_path):
        self.state_path = state_path
        self.lock = threading.RLock()
        self.state = empty_state()
        self._open_cache = {}
        self._load()

    # -- persistence --------------------------------------------------------
    def _load(self):
        if not self.state_path:
            return
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                doc = json.load(f)
        except (FileNotFoundError, ValueError):
            return
        if isinstance(doc, dict) and doc.get("format") == FORMAT:
            st = doc.get("state")
            if self._valid_state(st):
                self.state = st
                self._open_cache = {}

    def persist(self):
        if not self.state_path:
            return
        d = os.path.dirname(os.path.abspath(self.state_path))
        os.makedirs(d, exist_ok=True)
        doc = {"format": FORMAT, "version": FORMAT_VERSION, "state": self.state}
        data = json.dumps(doc, separators=(",", ":"), sort_keys=True)
        tmp = self.state_path + ".tmp.%d" % threading.get_ident()
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.state_path)
        try:
            dfd = os.open(d, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass

    # -- small accessors ----------------------------------------------------
    def d(self):
        return self.state["day"]

    def bump_day(self, day):
        if day > self.state["day"]:
            self.state["day"] = day

    def record_accept(self, day):
        """Assign the next acceptance sequence and raise the highest day."""
        st = self.state
        st["seq"] += 1
        seq = st["seq"]
        st["accepted_days"].append([seq, day])
        self.bump_day(day)
        return seq

    def effective(self, dep, day, seq_limit=None):
        crit = dep["criticality"]
        windows = dep["windows"]
        changes = dep.get("changes", [])
        if not changes:
            return crit, windows
        for ch in sorted(changes, key=lambda c: (c["day"], c.get("seq", 0))):
            if ch["day"] > day:
                break
            if seq_limit is not None and ch.get("seq", 0) >= seq_limit:
                continue
            if "criticality" in ch:
                crit = ch["criticality"]
            if "windows" in ch:
                windows = ch["windows"]
        return crit, windows

    def dep_packages_at(self, dep_id, day, seq_limit=None):
        """Latest scan up to (day, seq_limit): ({(eco,pkg): version}, scan_day)."""
        dep = self.state["deployments"][dep_id]
        latest = None
        for scan in dep.get("scans", []):
            if scan["day"] > day:
                continue
            if seq_limit is not None and scan["seq"] >= seq_limit:
                continue
            if latest is None or (scan["day"], scan["seq"]) > \
                    (latest["day"], latest["seq"]):
                latest = scan
        if latest is None:
            return {}, None
        return {(p["ecosystem"], p["package"]): p["version"]
                for p in latest["packages"]}, latest["day"]

    def frozen(self, dep_id, day):
        for fz in self.state.get("freezes", []):
            if fz["deployment_id"] == dep_id and fz["from"] <= day <= fz["until"]:
                return True
        return False

    def find_release(self, ecosystem, package, version_text):
        rels = self.state["releases"].get(pkgkey(ecosystem, package), [])
        target = parse_version(ecosystem, version_text)
        for rel in rels:
            if cmp_parsed(ecosystem, parse_version(ecosystem, rel["version"]),
                          target) == 0:
                return rel
        return None

    # -- advisory state over time -----------------------------------------
    def adv_state(self, adv, day, seq_limit=None):
        """(covering, ranges, severity) for advisory at end of `day`."""
        if adv["published_day"] > day:
            return False, adv["base_ranges"], adv["base_severity"]
        if seq_limit is not None and adv["published_seq"] >= seq_limit:
            return False, adv["base_ranges"], adv["base_severity"]
        covering = True
        ranges = adv["base_ranges"]
        severity = adv["base_severity"]
        for ev in adv.get("events", []):
            if ev["day"] > day:
                break
            if seq_limit is not None and ev["seq"] >= seq_limit:
                break
            if ev["type"] == "withdraw":
                covering = False
            else:
                if covering:
                    if "ranges" in ev:
                        ranges = ev["ranges"]
                    if "severity" in ev:
                        severity = ev["severity"]
        return covering, ranges, severity

    def adv_current(self, adv):
        ranges = adv["base_ranges"]
        severity = adv["base_severity"]
        for ev in adv.get("events", []):
            if ev["type"] == "withdraw":
                continue
            if "ranges" in ev:
                ranges = ev["ranges"]
            if "severity" in ev:
                severity = ev["severity"]
        return ranges, severity

    def exploited_at(self, adv, day, seq_limit=None):
        ed = adv.get("exploited_day")
        if ed is None or ed > day:
            return False
        if seq_limit is not None and adv.get("exploited_seq", 0) >= seq_limit:
            return False
        return True

    # -- exposure history --------------------------------------------------
    def compute_open(self, day_limit, seq_limit=None):
        """Open exposures at the end of day_limit.

        Every exposure is derived from the accepted scan and advisory event
        timeline, so late scans and amendments change the past correctly.
        """
        key = (id(self.state), self.state["seq"], day_limit, seq_limit)
        cached = self._open_cache.get(key)
        if cached is not None:
            return cached

        st = self.state
        advs = st["advisories"]
        adv_by_pkg = {}
        for aid, adv in advs.items():
            adv_by_pkg.setdefault(
                pkgkey(adv["ecosystem"], adv["package"]), []).append(adv)

        adv_state_cache = {}
        cover_cache = {}
        baselines_by_pair = {}
        for base in st.get("baselines", []):
            baselines_by_pair.setdefault(
                (base["deployment_id"], base["advisory_id"]), []).append(base)
        adv_events = {}

        def get_adv_events(adv):
            aid = adv["advisory_id"]
            got = adv_events.get(aid)
            if got is not None:
                return got
            evs = []
            if adv["published_day"] <= day_limit and (
                    seq_limit is None or adv["published_seq"] < seq_limit):
                evs.append((adv["published_day"], adv["published_seq"], 1,
                            ("cover", adv["base_ranges"])))
            for ev in adv.get("events", []):
                if ev["day"] > day_limit:
                    break
                if seq_limit is not None and ev["seq"] >= seq_limit:
                    break
                if ev["type"] == "withdraw":
                    evs.append((ev["day"], ev["seq"], 1, ("withdraw",)))
                else:
                    evs.append((ev["day"], ev["seq"], 1,
                                ("amend", ev.get("ranges"))))
            adv_events[aid] = evs
            return evs

        out = []
        for dep_id, dep in st["deployments"].items():
            scans = []
            for scan in dep.get("scans", []):
                if scan["day"] > day_limit:
                    continue
                if seq_limit is not None and scan["seq"] >= seq_limit:
                    continue
                scans.append(scan)
            if not scans:
                continue
            scans.sort(key=lambda s: (s["day"], s["seq"]))
            cur_map, _ = self.dep_packages_at(dep_id, day_limit, seq_limit)
            if not cur_map:
                continue
            scan_events = []
            for scan in scans:
                mapping = {}
                for p in scan["packages"]:
                    mapping[p["package"] + "\0" + p["ecosystem"]] = \
                        p["version"]
                scan_events.append((scan["day"], scan["seq"], 0, mapping))
            for (eco, pkg), version in cur_map.items():
                for adv in adv_by_pkg.get(pkgkey(eco, pkg), []):
                    aid = adv["advisory_id"]
                    cached = adv_state_cache.get(aid)
                    if cached is None:
                        covering, ranges, _sev = self.adv_state(
                            adv, day_limit, seq_limit)
                        cached = (covering, ranges)
                        adv_state_cache[aid] = cached
                    covering, ranges = cached
                    if not covering:
                        continue
                    ck = (aid, version)
                    hit = cover_cache.get(ck)
                    if hit is None:
                        hit = in_ranges(eco, version, ranges)
                        cover_cache[ck] = hit
                    if not hit:
                        continue
                    start = self._pair_open_start(
                        dep_id, scans, scan_events, (eco, pkg), adv,
                        get_adv_events(adv),
                        baselines_by_pair.get((dep_id, aid), ()), day_limit)
                    if start is None:
                        continue
                    out.append({
                        "deployment_id": dep_id,
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": version,
                        "opened_day": start,
                    })
        out.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
        if len(self._open_cache) > 64:
            self._open_cache = {}
        self._open_cache[key] = out
        return out

    def _pair_open_start(self, dep_id, scans, scan_events, key, adv,
                         adv_events, baselines, day_limit):
        events = list(scan_events)
        events.extend(adv_events)
        # Legacy imports only know the latest scan.  An exposure that was
        # already open in the exported document anchors its true opened_day.
        kstr = key[1] + "\0" + key[0]
        for base in baselines:
            b_open = base["opened_day"]
            if b_open > day_limit:
                continue
            b_seq = base.get("import_seq", 0)
            superseded = False
            for scan in scans:
                if scan.get("seq", 0) > b_seq and scan["day"] <= b_open:
                    superseded = True
                    break
            if superseded:
                continue
            events.append((b_open, -1, 0, {kstr: base["version"]}))
        events.sort(key=lambda e: (e[0], e[1]))
        eco = adv["ecosystem"]
        covering = False
        ranges = adv["base_ranges"]
        version = None
        start = None
        for d, _s, typ, val in events:
            if typ == 0:
                version = val.get(kstr)
            else:
                if val[0] == "cover":
                    covering = True
                    ranges = val[1]
                elif val[0] == "amend":
                    if covering and val[1] is not None:
                        ranges = val[1]
                else:
                    covering = False
            holds = covering and version is not None and \
                in_ranges(eco, version, ranges)
            if holds:
                if start is None:
                    start = d
            else:
                start = None
        return start

    # -- derived views -----------------------------------------------------
    def _acceptance_index(self, read_day, seq_limit):
        idx = {}
        for acc in self.state.get("acceptances", []):
            if acc["day"] > read_day:
                continue
            if seq_limit is not None and acc.get("seq", 0) >= seq_limit:
                continue
            if acc["from"] <= read_day <= acc["until"]:
                k = (acc["deployment_id"], acc["advisory_id"])
                idx[k] = max(idx.get(k, acc["until"]), acc["until"])
        return idx

    def accepted_until(self, dep_id, adv_id, read_day, seq_limit=None):
        best = None
        for acc in self.state.get("acceptances", []):
            if acc["deployment_id"] != dep_id or \
                    acc["advisory_id"] != adv_id:
                continue
            if acc["day"] > read_day:
                continue
            if seq_limit is not None and acc.get("seq", 0) >= seq_limit:
                continue
            if acc["from"] <= read_day <= acc["until"]:
                if best is None or acc["until"] > best:
                    best = acc["until"]
        return best

    def _requires_of(self, eco, package, version_text):
        rel = self.find_release(eco, package, version_text)
        if rel is None:
            return []
        return rel.get("requires", [])

    def via_for(self, dep_id, read_day, seq_limit):
        """Map (eco,pkg) -> list of top-level package names reaching it."""
        pkgs, _ = self.dep_packages_at(dep_id, read_day, seq_limit)
        rev = {}
        for (eco, pkg) in pkgs:
            for req in self._requires_of(eco, pkg, pkgs[(eco, pkg)]):
                q = (eco, req["package"])
                if q in pkgs:
                    rev.setdefault(q, set()).add((eco, pkg))
        required_by = set(rev.keys())
        top = [k for k in pkgs if k not in required_by]
        result = {}
        for target in pkgs:
            ancestors = set()
            stack = [target]
            while stack:
                x = stack.pop()
                for y in rev.get(x, ()):
                    if y not in ancestors:
                        ancestors.add(y)
                        stack.append(y)
            names = set()
            for k in top:
                if k == target or k in ancestors:
                    names.add(k[1])
            result[target] = sorted(names)
        return result

    def build_exposure_views(self, recs, read_day, seq_limit=None):
        acc_idx = self._acceptance_index(read_day, seq_limit)
        via_cache = {}
        adv_cache = {}
        out = []
        for rec in recs:
            dep_id = rec["deployment_id"]
            aid = rec["advisory_id"]
            adv = self.state["advisories"][aid]
            if dep_id not in via_cache:
                via_cache[dep_id] = self.via_for(dep_id, read_day, seq_limit)
            if aid not in adv_cache:
                adv_cache[aid] = self.adv_state(adv, read_day, seq_limit)
            _, _, sev = adv_cache[aid]
            exploited = self.exploited_at(adv, read_day, seq_limit)
            fix_by = rec["opened_day"] + fix_bucket(sev)
            until = acc_idx.get((dep_id, aid))
            accepted = until is not None
            overdue = (read_day > fix_by) and not accepted
            via = via_cache[dep_id].get(
                (rec["ecosystem"], rec["package"]), [])
            out.append({
                "deployment_id": dep_id,
                "advisory_id": aid,
                "ecosystem": rec["ecosystem"],
                "package": rec["package"],
                "version": rec["version"],
                "via": via,
                "opened_day": rec["opened_day"],
                "fix_by": fix_by,
                "exploited": exploited,
                "overdue": overdue,
                "accepted_until": until,
            })
        return out

    def deployment_view(self, dep_id, read_day, seq_limit=None):
        dep = self.state["deployments"][dep_id]
        crit, windows = self.effective(dep, read_day, seq_limit)
        pkgs, last_day = self.dep_packages_at(dep_id, read_day, seq_limit)
        packages = [{"ecosystem": eco, "package": pkg,
                     "version": pkgs[(eco, pkg)]}
                    for (eco, pkg) in sorted(pkgs.keys())]
        return {
            "deployment_id": dep_id,
            "team_id": dep["team_id"],
            "criticality": crit,
            "windows": list(windows),
            "packages": packages,
            "last_scan_day": last_day,
        }

    def advisory_view(self, adv):
        ranges, severity = self.adv_current(adv)
        return {
            "advisory_id": adv["advisory_id"],
            "ecosystem": adv["ecosystem"],
            "package": adv["package"],
            "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                       for r in ranges],
            "severity": severity,
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"],
            "amended_day": adv.get("amended_day"),
            "withdrawn_day": adv.get("withdrawn_day"),
        }

    # -- summary ------------------------------------------------------------
    def summary_at(self, read_day, seq_limit=None):
        recs = self.compute_open(read_day, seq_limit)
        acc_idx = self._acceptance_index(read_day, seq_limit)
        crit_cache = {}
        sev_cache = {}
        adv_cache = {}
        open_count = overdue = exploited_open = risk = 0
        for rec in recs:
            open_count += 1
            dep_id = rec["deployment_id"]
            aid = rec["advisory_id"]
            adv = self.state["advisories"][aid]
            if adv_cache.get(aid) is None:
                adv_cache[aid] = self.adv_state(adv, read_day, seq_limit)
            sev = adv_cache[aid][2]
            sev_cache[aid] = sev
            exploited = self.exploited_at(adv, read_day, seq_limit)
            if exploited:
                exploited_open += 1
            fix_by = rec["opened_day"] + fix_bucket(sev)
            accepted = (dep_id, aid) in acc_idx
            if (read_day > fix_by) and not accepted:
                overdue += 1
            if accepted:
                continue
            if crit_cache.get(dep_id) is None:
                dep = self.state["deployments"][dep_id]
                crit_cache[dep_id] = self.effective(
                    dep, read_day, seq_limit)[0]
            crit = crit_cache[dep_id]
            w = crit * sev
            if exploited:
                w *= 10
            if read_day > fix_by:
                w *= 5
            risk += w
        return {
            "day": read_day,
            "open_exposures": open_count,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }

    # -- plans --------------------------------------------------------------
    def _newer_versions(self, eco, package, current_version, cache):
        k = (eco, package, current_version)
        got = cache.get(k)
        if got is not None:
            return got
        cur = parse_version(eco, current_version)
        out = []
        for rel in self.state["releases"].get(pkgkey(eco, package), []):
            if rel.get("yanked"):
                continue
            vp = parse_version(eco, rel["version"])
            if cmp_parsed(eco, vp, cur) > 0:
                out.append((vp, rel["version"]))
        out.sort(key=version_sorter(eco))
        cache[k] = out
        return out

    def _req_holds(self, eco, req, post):
        q = (eco, req["package"])
        if q not in post:
            return False
        return version_in_range(eco, post[q], req["range"])

    def _build_upgrade_set(self, eco, cur_map, start_key, start_version,
                           ver_cache):
        upgrades = {start_key: start_version}
        for _ in range(120):
            post = dict(cur_map)
            post.update(upgrades)
            bad = None
            for s_key in list(post.keys()):
                s_eco = s_key[0]
                reqs = self._requires_of(s_eco, s_key[1], post[s_key])
                for req in reqs:
                    q_key = (s_eco, req["package"])
                    if s_key not in upgrades and q_key not in upgrades:
                        continue
                    if not self._req_holds(s_eco, req, post):
                        bad = (s_key, q_key, req)
                        break
                if bad is not None:
                    break
            if bad is None:
                return upgrades
            s_key, q_key, req = bad
            s_eco = s_key[0]
            if q_key not in cur_map:
                return None
            if s_key in upgrades:
                # Requirement of an upgraded package does not hold: change
                # the required package (unless that is our fixed target).
                if q_key == start_key:
                    return None
                picked = None
                for vp, vt in self._newer_versions(
                        s_eco, q_key[1], cur_map[q_key], ver_cache):
                    if version_in_range(s_eco, vt, req["range"]):
                        if upgrades.get(q_key) == vt:
                            continue
                        picked = vt
                        break
                if picked is None:
                    return None
                upgrades[q_key] = picked
            else:
                # A requirement on an upgraded package: upgrade the package
                # that lists it to a newer release whose requirement on the
                # upgraded package holds.
                picked = None
                for vp, vt in self._newer_versions(
                        s_eco, s_key[1], cur_map[s_key], ver_cache):
                    ok = True
                    for req2 in self._requires_of(s_eco, s_key[1], vt):
                        if (s_eco, req2["package"]) == q_key:
                            if not self._req_holds(s_eco, req2, post):
                                ok = False
                                break
                    if ok:
                        picked = vt
                        break
                if picked is None:
                    return None
                upgrades[s_key] = picked
        return None

    @staticmethod
    def _slot_key(dep_id, eco, pkg, version):
        if eco == "plain":
            return ("plain", dep_id, pkg, version)
        return ("shared", eco, pkg, version)

    def compute_plan(self, day, slots):
        st = self.state
        raw_open = self.compute_open(day, None)
        if not raw_open:
            return []
        accepted_keys = set(self._acceptance_index(day, None).keys())

        dep_cur = {}
        dep_crit = {}
        dep_ok = {}

        def get_dep(dep_id):
            if dep_id not in dep_cur:
                dep = st["deployments"][dep_id]
                crit, windows = self.effective(dep, day, None)
                cur, _ = self.dep_packages_at(dep_id, day, None)
                dep_cur[dep_id] = cur
                dep_crit[dep_id] = crit
                dep_ok[dep_id] = ((day % 7) in windows
                                  and not self.frozen(dep_id, day))
            return dep_cur[dep_id], dep_crit[dep_id], dep_ok[dep_id]

        adv_info = {}

        def get_adv(aid):
            info = adv_info.get(aid)
            if info is None:
                adv = st["advisories"][aid]
                covering, ranges, severity = self.adv_state(adv, day, None)
                info = {
                    "advisory_id": aid,
                    "ecosystem": adv["ecosystem"],
                    "package": adv["package"],
                    "covering": covering,
                    "ranges": ranges,
                    "severity": severity,
                    "exploited": self.exploited_at(adv, day, None),
                }
                adv_info[aid] = info
            return info

        adv_by_pkg = {}
        for aid in st["advisories"]:
            info = get_adv(aid)
            if info["covering"]:
                adv_by_pkg.setdefault(
                    (info["ecosystem"], info["package"]), []).append(info)

        open_pairs = set()
        exposures = []
        dep_exp_by_key = {}
        for rec in raw_open:
            dep_id = rec["deployment_id"]
            aid = rec["advisory_id"]
            open_pairs.add((dep_id, aid))
            cur, crit, ok = get_dep(dep_id)
            if not ok:
                continue
            key = (rec["ecosystem"], rec["package"])
            if key not in cur:
                continue
            info = get_adv(aid)
            fix_by = rec["opened_day"] + fix_bucket(info["severity"])
            w = crit * info["severity"]
            if info["exploited"]:
                w *= 10
            if day > fix_by:
                w *= 5
            accepted = (dep_id, aid) in accepted_keys
            if accepted:
                w = 0
            ex = {
                "deployment_id": dep_id,
                "advisory_id": aid,
                "ecosystem": key[0],
                "package": key[1],
                "key": key,
                "weight": w,
                "adv": info,
                "accepted": accepted,
            }
            exposures.append(ex)
            if not accepted:
                dep_exp_by_key.setdefault((dep_id, key), []).append(ex)
        if not any(not ex["accepted"] for ex in exposures):
            return []

        # Per-package release and requirement caches.
        rel_maps = {}
        req_cache = {}

        def release_map(eco, package):
            key = (eco, package)
            mp = rel_maps.get(key)
            if mp is None:
                mp = {}
                for rel in st["releases"].get(pkgkey(eco, package), []):
                    mp[rel["version"]] = rel.get("requires", [])
                rel_maps[key] = mp
            return mp

        def reqs_for(eco, package, version_text):
            ck = (eco, package, version_text)
            if ck in req_cache:
                return req_cache[ck]
            target = parse_version(eco, version_text)
            found = []
            for rv, reqs in release_map(eco, package).items():
                if cmp_parsed(eco, parse_version(eco, rv), target) == 0:
                    found = reqs
                    break
            req_cache[ck] = found
            return found

        newer_cache = {}

        def newer_versions(key, current_text):
            ck = (key, current_text)
            got = newer_cache.get(ck)
            if got is not None:
                return got
            eco = key[0]
            curp = parse_version(eco, current_text)
            out = []
            for rel in st["releases"].get(pkgkey(eco, key[1]), []):
                if rel.get("yanked"):
                    continue
                vp = parse_version(eco, rel["version"])
                if cmp_parsed(eco, vp, curp) > 0:
                    out.append((vp, rel["version"]))
            out.sort(key=version_sorter(eco))
            newer_cache[ck] = out
            return out

        pkg_req_any = {}

        def package_has_requirements(key):
            got = pkg_req_any.get(key)
            if got is None:
                got = False
                for _rv, reqs in release_map(key[0], key[1]).items():
                    if reqs:
                        got = True
                        break
                pkg_req_any[key] = got
            return got

        dep_has_requires = {}
        for dep_id, cur in dep_cur.items():
            dep_has_requires[dep_id] = any(
                package_has_requirements(key) for key in cur)

        def violation(over, cur):
            for s_key in cur:
                s_eco = s_key[0]
                if s_key in over:
                    for req in reqs_for(s_eco, s_key[1], over[s_key]):
                        q_key = (s_eco, req["package"])
                        qv = over.get(q_key, cur.get(q_key))
                        if qv is None or not version_in_range(
                                s_eco, qv, req["range"]):
                            return s_key, q_key, req
                else:
                    for req in reqs_for(s_eco, s_key[1], cur[s_key]):
                        q_key = (s_eco, req["package"])
                        if q_key in over and not version_in_range(
                                s_eco, over[q_key], req["range"]):
                            return s_key, q_key, req
            return None

        def solve(cur, target_key, target_version, base):
            if target_key in base and base[target_key] != target_version:
                return None
            fixed = dict(base)
            fixed[target_key] = target_version
            start = dict(base)
            start[target_key] = target_version
            seen = set()
            stack = [start]
            nodes = 0
            while stack:
                over = stack.pop()
                nodes += 1
                if nodes > 5000:
                    return None
                bad = violation(over, cur)
                if bad is None:
                    return over
                s_key, q_key, req = bad
                s_eco = s_key[0]
                branches = []
                if q_key not in fixed and q_key in cur:
                    s_post = over.get(s_key, cur[s_key])
                    for qv in ([cur[q_key]]
                               + [v for _p, v in newer_versions(
                                   q_key, cur[q_key])]):
                        if not version_in_range(s_eco, qv, req["range"]):
                            continue
                        no = dict(over)
                        if qv == cur[q_key]:
                            no.pop(q_key, None)
                        else:
                            no[q_key] = qv
                        if no != over:
                            branches.append(no)
                if s_key not in fixed:
                    qv = over.get(q_key, cur.get(q_key))
                    for sv in ([cur[s_key]]
                               + [v for _p, v in newer_versions(
                                   s_key, cur[s_key])]):
                        ok = True
                        for r2 in reqs_for(s_eco, s_key[1], sv):
                            if r2["package"] != q_key[1]:
                                continue
                            if qv is None or not version_in_range(
                                    s_eco, qv, r2["range"]):
                                ok = False
                                break
                        if not ok:
                            continue
                        no = dict(over)
                        if sv == cur[s_key]:
                            no.pop(s_key, None)
                        else:
                            no[s_key] = sv
                        if no != over:
                            branches.append(no)
                for nb in reversed(branches):
                    canon = tuple(sorted(nb.items()))
                    if canon not in seen:
                        seen.add(canon)
                        stack.append(nb)
            return None

        advisory_hits = {}
        groups = {}
        for ex in exposures:
            if ex["accepted"]:
                continue
            groups.setdefault(
                (ex["deployment_id"], ex["key"]), []).append(ex)

        candidates = []
        for (dep_id, key), gexps in groups.items():
            cur = dep_cur[dep_id]
            if key not in cur:
                continue
            crit = dep_crit[dep_id]
            cur_text = cur[key]
            gitems = [(ex["adv"], ex["weight"]) for ex in gexps]
            new_items = []
            for info in adv_by_pkg.get(key, ()):
                pair = (dep_id, info["advisory_id"])
                if pair in open_pairs or pair in accepted_keys:
                    continue
                w = crit * info["severity"]
                if info["exploited"]:
                    w *= 10
                new_items.append((info, w))
            opts = []
            for vp, vt in newer_versions(key, cur_text):
                closed_w = 0
                closed_n = 0
                for info, w in gitems:
                    ck = (info["advisory_id"], vt)
                    hit = advisory_hits.get(ck)
                    if hit is None:
                        hit = in_ranges(info["ecosystem"], vt,
                                        info["ranges"])
                        advisory_hits[ck] = hit
                    if not hit:
                        closed_w += w
                        closed_n += 1
                if closed_n == 0:
                    continue
                nw = 0
                for info, w in new_items:
                    ck = (info["advisory_id"], vt)
                    hit = advisory_hits.get(ck)
                    if hit is None:
                        hit = in_ranges(info["ecosystem"], vt,
                                        info["ranges"])
                        advisory_hits[ck] = hit
                    if hit:
                        nw += w
                opts.append((-(closed_w - nw), -closed_w, -closed_n, vp, vt))
                if not new_items and closed_n == len(gitems) and \
                        not dep_has_requires[dep_id]:
                    break
            if not opts:
                continue
            opts.sort(key=lambda o: (o[0], o[1], o[2], o[3]))
            sol = None
            if not dep_has_requires[dep_id]:
                sol = {key: opts[0][4]}
            else:
                for opt in opts:
                    sol = solve(cur, key, opt[4], {})
                    if sol is not None:
                        break
            if sol is not None:
                candidates.append({"dep": dep_id, "key": key,
                                   "upgrades": sol})

        chosen = {}
        used_slots = set()

        def evaluate(dep_id, base, union, changed):
            cur = dep_cur[dep_id]
            crit = dep_crit[dep_id]
            delta = 0
            closes = 0
            closed_weight = 0
            for key in changed:
                old_v = base.get(key, cur[key])
                new_v = union.get(key, cur[key])
                if old_v == new_v:
                    continue
                eco = key[0]
                for ex in dep_exp_by_key.get((dep_id, key), ()):
                    info = ex["adv"]
                    ck = (info["advisory_id"], old_v)
                    old_hold = advisory_hits.get(ck)
                    if old_hold is None:
                        old_hold = in_ranges(info["ecosystem"], old_v,
                                             info["ranges"])
                        advisory_hits[ck] = old_hold
                    ck = (info["advisory_id"], new_v)
                    new_hold = advisory_hits.get(ck)
                    if new_hold is None:
                        new_hold = in_ranges(info["ecosystem"], new_v,
                                             info["ranges"])
                        advisory_hits[ck] = new_hold
                    old_closed = not old_hold
                    new_closed = not new_hold
                    if old_closed == new_closed:
                        continue
                    if new_closed:
                        delta += ex["weight"]
                        closed_weight += ex["weight"]
                        closes += 1
                    else:
                        delta -= ex["weight"]
                for info in adv_by_pkg.get(key, ()):
                    pair = (dep_id, info["advisory_id"])
                    if pair in open_pairs:
                        continue
                    ck = (info["advisory_id"], old_v)
                    old_hold = advisory_hits.get(ck)
                    if old_hold is None:
                        old_hold = in_ranges(info["ecosystem"], old_v,
                                             info["ranges"])
                        advisory_hits[ck] = old_hold
                    ck = (info["advisory_id"], new_v)
                    new_hold = advisory_hits.get(ck)
                    if new_hold is None:
                        new_hold = in_ranges(info["ecosystem"], new_v,
                                             info["ranges"])
                        advisory_hits[ck] = new_hold
                    if old_hold == new_hold:
                        continue
                    if pair in accepted_keys:
                        w = 0
                    else:
                        w = crit * info["severity"]
                        if info["exploited"]:
                            w *= 10
                    if new_hold:
                        delta -= w
                    else:
                        delta += w
            return delta, closes, closed_weight

        def merge(base, cand_up):
            union = dict(base)
            changed = []
            for key, version in cand_up.items():
                if key in base:
                    if base[key] != version:
                        return None, None
                else:
                    union[key] = version
                    changed.append(key)
            return union, changed

        def slot_cost(dep_id, cur, union, changed, already):
            extra = set()
            for key in changed:
                sk = self._slot_key(dep_id, key[0], key[1], union[key])
                if sk not in used_slots and sk not in extra:
                    extra.add(sk)
            return len(extra), extra

        def find_extension():
            if len(used_slots) >= slots:
                return None
            if not any(dep_has_requires.values()):
                return None
            for ex in exposures:
                if ex["accepted"]:
                    continue
                dep_id = ex["deployment_id"]
                key = ex["key"]
                base = chosen.get(dep_id, {})
                cur = dep_cur[dep_id]
                post = base.get(key, cur[key])
                if not in_ranges(key[0], post, ex["adv"]["ranges"]):
                    continue
                if key in base:
                    continue
                for _vp, vt in newer_versions(key, cur[key]):
                    if in_ranges(key[0], vt, ex["adv"]["ranges"]):
                        continue
                    if dep_has_requires[dep_id]:
                        sol = solve(cur, key, vt, base)
                    else:
                        sol = dict(base)
                        sol[key] = vt
                    if sol is None:
                        continue
                    changed = [k for k, v in sol.items()
                               if base.get(k, cur[k]) != v]
                    if not changed:
                        continue
                    cost, extra = slot_cost(
                        dep_id, cur, sol, changed, used_slots)
                    if cost > slots - len(used_slots):
                        continue
                    delta, closes, closed_weight = evaluate(
                        dep_id, base, sol, changed)
                    if closes <= 0:
                        continue
                    return dep_id, sol, changed, extra, (
                        delta, closes, closed_weight)
            return None

        cand_by_dep = {}
        cand_by_sol_key = {}
        slot_watchers = {}
        for cid, cand in enumerate(candidates):
            dep_id = cand["dep"]
            cand_by_dep.setdefault(dep_id, set()).add(cid)
            for sol_key, version in cand["upgrades"].items():
                eco, pkg = sol_key
                cand_by_sol_key.setdefault(
                    (dep_id, sol_key), set()).add(cid)
                sk = self._slot_key(dep_id, eco, pkg, version)
                slot_watchers.setdefault(sk, set()).add(cid)

        gens = [0] * len(candidates)
        heap = []

        def push_candidate(cid):
            gens[cid] += 1
            gen = gens[cid]
            cand = candidates[cid]
            dep_id = cand["dep"]
            base = chosen.get(dep_id, {})
            union, changed = merge(base, cand["upgrades"])
            if union is None or not changed:
                return
            if dep_has_requires[dep_id] and \
                    violation(union, dep_cur[dep_id]) is not None:
                return
            cost, _extra = slot_cost(
                dep_id, dep_cur[dep_id], union, changed, used_slots)
            if cost > slots - len(used_slots):
                return
            delta, closes, closed_weight = evaluate(
                dep_id, base, union, changed)
            if closes <= 0:
                return
            key = cand["key"]
            entry = ((-delta, -closed_weight, cost, len(changed),
                      dep_id, key[0], key[1], cid), cid, gen)
            heapq.heappush(heap, entry)

        def recalc_candidates(ids):
            for cid in ids:
                push_candidate(cid)

        for cid in range(len(candidates)):
            push_candidate(cid)

        def affected_ids(dep_id, applied, extra):
            if dep_has_requires[dep_id]:
                ids = set(cand_by_dep.get(dep_id, ()))
            else:
                ids = set()
                for key in applied:
                    ids.update(cand_by_sol_key.get((dep_id, key), ()))
            for sk in extra:
                ids.update(slot_watchers.get(sk, ()))
            return ids

        while True:
            picked = None
            while heap:
                entry = heapq.heappop(heap)
                _score, cid, gen = entry
                if gen != gens[cid]:
                    continue
                if _score[2] > slots - len(used_slots):
                    continue
                picked = entry
                break
            if picked is not None:
                _score, cid, _gen = picked
                cand = candidates[cid]
                dep_id = cand["dep"]
                base = chosen.get(dep_id, {})
                union, changed = merge(base, cand["upgrades"])
                if union is None or not changed:
                    gens[cid] += 1
                    continue
                cost, extra = slot_cost(
                    dep_id, dep_cur[dep_id], union, changed, used_slots)
                if cost > slots - len(used_slots):
                    continue
                if dep_has_requires[dep_id] and \
                        violation(union, dep_cur[dep_id]) is not None:
                    gens[cid] += 1
                    continue
                delta, closes, closed_weight = evaluate(
                    dep_id, base, union, changed)
                if closes <= 0:
                    gens[cid] += 1
                    continue
                chosen[dep_id] = union
                used_slots.update(extra)
                recalc_candidates(affected_ids(dep_id, changed, extra))
                continue
            ext = find_extension()
            if ext is None:
                break
            dep_id, sol, changed, extra, _ev = ext
            chosen[dep_id] = sol
            used_slots.update(extra)
            recalc_candidates(affected_ids(dep_id, changed, extra))

        out = []
        for dep_id, ups in chosen.items():
            for (eco, pkg), version in ups.items():
                out.append({"deployment_id": dep_id, "ecosystem": eco,
                            "package": pkg, "version": version})
        out.sort(key=lambda u: (u["deployment_id"], u["ecosystem"],
                                u["package"]))
        return out

    # -- reset / import / export -------------------------------------------
    def _valid_state(self, st):
        try:
            return self._check_state(st)
        except (ApiError, KeyError, TypeError, ValueError):
            return False

    def _check_state(self, st):
        if not isinstance(st, dict) or set(st.keys()) != STATE_KEYS:
            return False
        if not is_int(st["day"]) or st["day"] < 0:
            return False
        if not is_int(st["seq"]) or st["seq"] < 0:
            return False
        for k in ("import_floor", "scan_floor"):
            v = st[k]
            if v is not None and (not is_int(v) or v < 0):
                return False
        if not isinstance(st["teams"], dict) or \
                not isinstance(st["tokens"], dict):
            return False
        for tid in st["teams"]:
            if not valid_id(tid):
                return False
            if not isinstance(st["teams"][tid], dict):
                return False
        for tok, ident in st["tokens"].items():
            if not is_str(tok) or tok == "" or not is_str(ident):
                return False
        if not isinstance(st["all_tokens"], list) or \
                any(not is_str(x) for x in st["all_tokens"]):
            return False
        for name in ("deployments", "releases", "advisories", "plans", "idem"):
            if not isinstance(st[name], dict):
                return False
        for name in ("freezes", "acceptances", "accepted_days", "baselines"):
            if not isinstance(st[name], list):
                return False
        for did, dep in st["deployments"].items():
            if not valid_id(did) or not isinstance(dep, dict):
                return False
            if not is_str(dep["team_id"]) or dep["team_id"] not in st["teams"]:
                return False
            require_int_range(dep["criticality"], 1, 5, "criticality")
            require_windows(dep["windows"])
            if not isinstance(dep["changes"], list) or \
                    not isinstance(dep["scans"], list):
                return False
            for ch in dep["changes"]:
                if not isinstance(ch, dict):
                    return False
                require_day(ch["day"])
                if not is_int(ch.get("seq", 0)) or ch.get("seq", 0) < 0:
                    return False
                if "criticality" not in ch and "windows" not in ch:
                    return False
                if "criticality" in ch:
                    require_int_range(ch["criticality"], 1, 5, "criticality")
                if "windows" in ch:
                    require_windows(ch["windows"])
            for scan in dep["scans"]:
                if not isinstance(scan, dict):
                    return False
                require_day(scan["day"])
                if not is_int(scan.get("seq", 0)) or scan.get("seq", 0) < 0:
                    return False
                if not isinstance(scan["packages"], list):
                    return False
                seen = set()
                for p in scan["packages"]:
                    if not isinstance(p, dict):
                        return False
                    eco = p["ecosystem"]
                    if eco not in ECOSYSTEMS:
                        return False
                    require_name(p["package"])
                    parse_version(eco, p["version"])
                    if (eco, p["package"]) in seen:
                        return False
                    seen.add((eco, p["package"]))
        for k, rels in st["releases"].items():
            if not is_str(k) or "|" not in k or not isinstance(rels, list):
                return False
            key_eco, key_pkg = split_pkgkey(k)
            if key_eco not in ECOSYSTEMS or not valid_name(key_pkg):
                return False
            for rel in rels:
                if not isinstance(rel, dict):
                    return False
                eco = rel["ecosystem"]
                if eco not in ECOSYSTEMS or eco != key_eco:
                    return False
                if rel["package"] != key_pkg:
                    return False
                parse_version(eco, rel["version"])
                require_day(rel["day"])
                if not isinstance(rel["yanked"], bool):
                    return False
                require_requires(eco, key_pkg, rel.get("requires", []))
        for aid, adv in st["advisories"].items():
            if not valid_id(aid) or not isinstance(adv, dict):
                return False
            if adv["advisory_id"] != aid:
                return False
            eco = adv["ecosystem"]
            if eco not in ECOSYSTEMS:
                return False
            require_name(adv["package"])
            ranges = require_ranges(eco, adv["base_ranges"])
            if ranges != adv["base_ranges"]:
                return False
            require_int_range(adv["base_severity"], 0, 100, "severity")
            require_int_range(adv["likelihood"], 0, 1000, "likelihood")
            require_day(adv["published_day"])
            if not is_int(adv["published_seq"]) or adv["published_seq"] < 0:
                return False
            if not isinstance(adv["events"], list):
                return False
            for ev in adv["events"]:
                if not isinstance(ev, dict):
                    return False
                require_day(ev["day"])
                if not is_int(ev["seq"]) or ev["seq"] < 0:
                    return False
                if ev["type"] == "withdraw":
                    if "ranges" in ev or "severity" in ev:
                        return False
                elif ev["type"] == "amend":
                    if "ranges" not in ev and "severity" not in ev:
                        return False
                    if "ranges" in ev:
                        require_ranges(eco, ev["ranges"])
                    if "severity" in ev:
                        require_int_range(ev["severity"], 0, 100,
                                          "severity")
                else:
                    return False
            if adv["exploited_day"] is not None:
                require_day(adv["exploited_day"])
            if not is_int(adv["exploited_seq"]) or adv["exploited_seq"] < 0:
                return False
            if adv["amended_day"] is not None:
                require_day(adv["amended_day"])
            if adv["withdrawn_day"] is not None:
                require_day(adv["withdrawn_day"])
        for pday, plan in st["plans"].items():
            if not is_str(pday) or not isinstance(plan, dict):
                return False
            require_day(plan["day"])
            require_int_range(plan["slots"], 0, 1000, "slots")
            if not isinstance(plan["upgrades"], list):
                return False
            for u in plan["upgrades"]:
                if not isinstance(u, dict):
                    return False
                if u["deployment_id"] not in st["deployments"]:
                    return False
                if u["ecosystem"] not in ECOSYSTEMS:
                    return False
                require_name(u["package"])
                parse_version(u["ecosystem"], u["version"])
        for ident, store in st["idem"].items():
            if not is_str(ident) or not isinstance(store, dict):
                return False
            for key, rec in store.items():
                if not is_str(key) or not isinstance(rec, dict):
                    return False
                if not is_str(rec["path"]) or not is_str(rec["body"]):
                    return False
                if not is_int(rec["status"]):
                    return False
                if "response" not in rec:
                    return False
        for fz in st["freezes"]:
            if not isinstance(fz, dict):
                return False
            if fz["deployment_id"] not in st["deployments"]:
                return False
            require_day(fz["day"])
            require_day(fz["from"])
            require_day(fz["until"])
            if fz["until"] < fz["from"]:
                return False
        for acc in st["acceptances"]:
            if not isinstance(acc, dict):
                return False
            if acc["deployment_id"] not in st["deployments"]:
                return False
            if acc["advisory_id"] not in st["advisories"]:
                return False
            require_day(acc["day"])
            require_day(acc["from"])
            require_day(acc["until"])
            if not is_int(acc.get("seq", 0)) or acc.get("seq", 0) < 0:
                return False
        for pair in st["accepted_days"]:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                return False
            if not is_int(pair[0]) or not is_int(pair[1]):
                return False
            if pair[0] < 0 or pair[1] < 0:
                return False
        for base in st["baselines"]:
            if not isinstance(base, dict):
                return False
            if base["deployment_id"] not in st["deployments"]:
                return False
            if base["advisory_id"] not in st["advisories"]:
                return False
            eco = base["ecosystem"]
            if eco not in ECOSYSTEMS:
                return False
            require_name(base["package"])
            parse_version(eco, base["version"])
            require_day(base["opened_day"])
            if not is_int(base.get("import_seq", 0)) or \
                    base.get("import_seq", 0) < 0:
                return False
        return True

    def _convert_stage1(self, st):
        if not isinstance(st, dict):
            raise vfail("invalid document")
        required = {"day", "teams", "tokens", "all_tokens", "deployments",
                    "releases", "advisories", "exposures", "plans", "idem"}
        if not required.issubset(st.keys()):
            raise vfail("invalid document")
        if not is_int(st["day"]) or st["day"] < 0:
            raise vfail("invalid document")
        if not isinstance(st["teams"], dict) or \
                not isinstance(st["tokens"], dict) or \
                not isinstance(st["all_tokens"], list) or \
                not isinstance(st["deployments"], dict) or \
                not isinstance(st["releases"], dict) or \
                not isinstance(st["advisories"], dict) or \
                not isinstance(st["exposures"], list) or \
                not isinstance(st["plans"], dict) or \
                not isinstance(st["idem"], dict):
            raise vfail("invalid document")
        out = copy.deepcopy(st)
        out["freezes"] = []
        newrel = {}
        for pkg, rels in st["releases"].items():
            if not isinstance(pkg, str) or not isinstance(rels, list):
                raise vfail("invalid document")
            k = pkgkey("plain", pkg)
            clean = []
            for r in rels:
                if not isinstance(r, dict) or "version" not in r:
                    raise vfail("invalid document")
                clean.append({
                    "ecosystem": "plain",
                    "package": r.get("package", pkg),
                    "version": r["version"],
                    "day": r.get("day", 0),
                    "yanked": bool(r.get("yanked", False)),
                    "requires": copy.deepcopy(r.get("requires", [])),
                })
            newrel[k] = clean
        out["releases"] = newrel
        for adv in out["advisories"].values():
            if not isinstance(adv, dict):
                raise vfail("invalid document")
            adv["ecosystem"] = "plain"
            adv.setdefault("ranges", adv.get("base_ranges", []))
        for dep in out["deployments"].values():
            if not isinstance(dep, dict) or \
                    not isinstance(dep.get("packages"), list):
                raise vfail("invalid document")
            dep["packages"] = [dict(p, ecosystem="plain")
                               for p in dep["packages"]]
            dep["packages"].sort(key=lambda p: (p["ecosystem"], p["package"]))
        for ex in out["exposures"]:
            if not isinstance(ex, dict):
                raise vfail("invalid document")
            ex["ecosystem"] = "plain"
        for plan in out["plans"].values():
            if not isinstance(plan, dict):
                raise vfail("invalid document")
            for u in plan.get("upgrades", []):
                u["ecosystem"] = "plain"
        return out

    def _convert_stage2(self, st):
        if not isinstance(st, dict):
            raise vfail("invalid document")
        need = {"day", "teams", "tokens", "all_tokens", "deployments",
                "releases", "advisories", "plans", "idem"}
        if not need.issubset(st.keys()):
            raise vfail("invalid document")
        if not is_int(st["day"]) or st["day"] < 0:
            raise vfail("invalid document")
        for k in ("teams", "tokens", "deployments", "releases", "advisories",
                  "plans", "idem"):
            if not isinstance(st[k], dict):
                raise vfail("invalid document")
        if not isinstance(st["all_tokens"], list):
            raise vfail("invalid document")
        freezes = st.get("freezes", [])
        if not isinstance(freezes, list):
            raise vfail("invalid document")
        out = empty_state()
        out["day"] = st["day"]
        out["teams"] = copy.deepcopy(st["teams"])
        out["tokens"] = copy.deepcopy(st["tokens"])
        out["all_tokens"] = copy.deepcopy(st["all_tokens"])
        out["plans"] = copy.deepcopy(st["plans"])
        out["idem"] = copy.deepcopy(st["idem"])
        out["freezes"] = copy.deepcopy(freezes)

        # Build a chronological ordering for sequence numbers.
        timeline = []  # (day, kind_rank, payload_ref)
        rel_out = {}
        for k, rels in st["releases"].items():
            if not is_str(k) or not isinstance(rels, list):
                raise vfail("invalid document")
            if "|" in k:
                eco, pkg = split_pkgkey(k)
            else:
                eco, pkg = "plain", k
            if eco not in ECOSYSTEMS or not valid_name(pkg):
                raise vfail("invalid document")
            clean = []
            for r in rels:
                if not isinstance(r, dict) or "version" not in r:
                    raise vfail("invalid document")
                r_eco = r.get("ecosystem", eco)
                r_pkg = r.get("package", pkg)
                if r_eco != eco or r_pkg != pkg:
                    raise vfail("invalid document")
                parse_version(eco, r["version"])
                r_day = require_day(r.get("day", 0))
                reqs = copy.deepcopy(r.get("requires", []))
                if not isinstance(reqs, list):
                    raise vfail("invalid document")
                reqs = require_requires(eco, pkg, reqs)
                clean.append({
                    "ecosystem": eco,
                    "package": pkg,
                    "version": r["version"],
                    "day": r_day,
                    "yanked": bool(r.get("yanked", False)),
                    "requires": reqs,
                })
            rel_out[pkgkey(eco, pkg)] = clean
        out["releases"] = rel_out

        deps_out = {}
        for did, dep in st["deployments"].items():
            if not valid_id(did) or not isinstance(dep, dict):
                raise vfail("invalid document")
            if not is_str(dep.get("team_id")) or \
                    dep["team_id"] not in out["teams"]:
                raise vfail("invalid document")
            crit = require_int_range(dep["criticality"], 1, 5, "criticality")
            windows = require_windows(dep["windows"])
            scans = []
            last = dep.get("last_scan_day")
            if last is not None:
                lday = require_day(last)
                raw_pkgs = dep.get("packages", [])
                if not isinstance(raw_pkgs, list):
                    raise vfail("invalid document")
                pkgs = []
                seen = set()
                for p in raw_pkgs:
                    if not isinstance(p, dict):
                        raise vfail("invalid document")
                    p_eco = p.get("ecosystem", "plain")
                    if p_eco not in ECOSYSTEMS:
                        raise vfail("invalid document")
                    name = require_name(p["package"])
                    parse_version(p_eco, p["version"])
                    if (p_eco, name) in seen:
                        raise vfail("invalid document")
                    seen.add((p_eco, name))
                    pkgs.append({"ecosystem": p_eco, "package": name,
                                 "version": p["version"]})
                pkgs.sort(key=lambda p: (p["ecosystem"], p["package"]))
                scan = {"day": lday, "seq": 0, "packages": pkgs}
                scans.append(scan)
                timeline.append((lday, 0, scan))
            changes = []
            raw_changes = dep.get("changes", [])
            if not isinstance(raw_changes, list):
                raise vfail("invalid document")
            for ch in raw_changes:
                if not isinstance(ch, dict) or "day" not in ch:
                    raise vfail("invalid document")
                c = {"day": require_day(ch["day"]), "seq": 0}
                if "criticality" in ch:
                    c["criticality"] = require_int_range(
                        ch["criticality"], 1, 5, "criticality")
                if "windows" in ch:
                    c["windows"] = require_windows(ch["windows"])
                if "criticality" not in c and "windows" not in c:
                    raise vfail("invalid document")
                changes.append(c)
                timeline.append((c["day"], 1, c))
            deps_out[did] = {
                "team_id": dep["team_id"],
                "criticality": crit,
                "windows": windows,
                "changes": changes,
                "scans": scans,
            }
        out["deployments"] = deps_out

        adv_out = {}
        for aid, adv in st["advisories"].items():
            if not valid_id(aid) or not isinstance(adv, dict):
                raise vfail("invalid document")
            eco = adv.get("ecosystem", "plain")
            if eco not in ECOSYSTEMS:
                raise vfail("invalid document")
            package = require_name(adv["package"])
            ranges_in = adv.get("ranges", adv.get("base_ranges", []))
            ranges = require_ranges(eco, ranges_in)
            severity = require_int_range(
                adv.get("severity", adv.get("base_severity", 0)),
                0, 100, "severity")
            likelihood = require_int_range(adv.get("likelihood", 0),
                                           0, 1000, "likelihood")
            pub = require_day(adv["published_day"])
            expd = adv.get("exploited_day")
            if expd is not None:
                require_day(expd)
            a = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": package,
                "base_ranges": ranges,
                "base_severity": severity,
                "likelihood": likelihood,
                "published_day": pub,
                "published_seq": 0,
                "events": [],
                "exploited_day": expd,
                "exploited_seq": 0,
                "amended_day": None,
                "withdrawn_day": None,
            }
            adv_out[aid] = a
            timeline.append((a["published_day"], 2, a))
            if a["exploited_day"] is not None:
                timeline.append((a["exploited_day"], 3, a))
        out["advisories"] = adv_out

        timeline.sort(key=lambda t: (t[0], t[1]))
        seq = 0
        for _day, rank, obj in timeline:
            seq += 1
            if rank in (0, 1):
                obj["seq"] = seq
            elif rank == 2:
                obj["published_seq"] = seq
            else:
                obj["exploited_seq"] = seq
        out["seq"] = seq
        out["import_floor"] = st["day"]
        out["scan_floor"] = None

        # Keep the true opened_day of exposures that were already open when
        # the legacy document was exported, even though the document only
        # carries each deployment's latest scan.
        raw_exps = st.get("exposures", [])
        if not isinstance(raw_exps, list):
            raise vfail("invalid document")
        baselines = []
        seen_open = set()
        for rec in raw_exps:
            if not isinstance(rec, dict):
                raise vfail("invalid document")
            if rec.get("closed_day") is not None:
                continue
            did = rec.get("deployment_id")
            aid = rec.get("advisory_id")
            if did not in deps_out or aid not in adv_out:
                raise vfail("invalid document")
            adv = adv_out[aid]
            eco = adv["ecosystem"]
            package = adv["package"]
            if rec.get("package", package) != package:
                raise vfail("invalid document")
            version = rec["version"]
            parse_version(eco, version)
            opened = require_day(rec["opened_day"])
            if (did, aid) in seen_open:
                raise vfail("invalid document")
            seen_open.add((did, aid))
            baselines.append({
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": eco,
                "package": package,
                "version": version,
                "opened_day": opened,
                "import_seq": seq,
            })
        out["baselines"] = baselines
        return out

    def _convert_stage3(self, st):
        if not isinstance(st, dict):
            raise vfail("invalid document")
        deps = st.get("deployments")
        event_shape = isinstance(deps, dict) and (
            (bool(deps) and all(isinstance(d, dict) and "scans" in d
                                for d in deps.values()))
            or (not deps and "seq" in st))
        if not event_shape:
            # A stage-3 export may still use the stage-2 state layout (latest
            # scan only) plus requirements.
            out = self._convert_stage2(st)
            out["scan_floor"] = out["import_floor"]
            return out

        if not is_int(st.get("day")) or st["day"] < 0:
            raise vfail("invalid document")
        for k in ("teams", "tokens", "all_tokens", "deployments", "releases",
                  "advisories", "plans", "idem"):
            if k not in st:
                raise vfail("invalid document")
        out = empty_state()
        out["day"] = st["day"]
        for k in ("teams", "tokens", "all_tokens", "plans", "idem"):
            out[k] = copy.deepcopy(st[k])
        out["freezes"] = copy.deepcopy(st.get("freezes", []))
        if not isinstance(out["freezes"], list):
            raise vfail("invalid document")

        rel_out = {}
        for k, rels in st["releases"].items():
            if not isinstance(rels, list):
                raise vfail("invalid document")
            if "|" in k:
                eco, pkg = split_pkgkey(k)
            else:
                eco, pkg = "plain", k
            if eco not in ECOSYSTEMS or not valid_name(pkg):
                raise vfail("invalid document")
            clean = []
            for r in rels:
                if not isinstance(r, dict) or "version" not in r:
                    raise vfail("invalid document")
                r_eco = r.get("ecosystem", eco)
                r_pkg = r.get("package", pkg)
                if r_eco != eco or r_pkg != pkg:
                    raise vfail("invalid document")
                reqs = copy.deepcopy(r.get("requires", []))
                if not isinstance(reqs, list):
                    raise vfail("invalid document")
                clean.append({
                    "ecosystem": eco,
                    "package": pkg,
                    "version": r["version"],
                    "day": r.get("day", 0),
                    "yanked": bool(r.get("yanked", False)),
                    "requires": reqs,
                })
            rel_out[pkgkey(eco, pkg)] = clean
        out["releases"] = rel_out

        max_seq = 0
        deps_out = {}
        for did, dep in st["deployments"].items():
            if not isinstance(dep, dict):
                raise vfail("invalid document")
            scans = []
            if not isinstance(dep.get("scans", []), list):
                raise vfail("invalid document")
            for scan in dep.get("scans", []):
                if not isinstance(scan, dict) or \
                        not isinstance(scan.get("packages"), list):
                    raise vfail("invalid document")
                s = {"day": scan.get("day"), "seq": scan.get("seq", 0),
                     "packages": copy.deepcopy(scan["packages"])}
                if not is_int(s["seq"]) or s["seq"] < 0:
                    raise vfail("invalid document")
                max_seq = max(max_seq, s["seq"])
                scans.append(s)
            changes = []
            if not isinstance(dep.get("changes", []), list):
                raise vfail("invalid document")
            for ch in dep.get("changes", []):
                if not isinstance(ch, dict):
                    raise vfail("invalid document")
                c = copy.deepcopy(ch)
                if not is_int(c.get("seq", 0)) or c.get("seq", 0) < 0:
                    raise vfail("invalid document")
                c.setdefault("seq", 0)
                max_seq = max(max_seq, c["seq"])
                changes.append(c)
            deps_out[did] = {
                "team_id": dep.get("team_id"),
                "criticality": dep.get("criticality"),
                "windows": copy.deepcopy(dep.get("windows")),
                "changes": changes,
                "scans": scans,
            }
        out["deployments"] = deps_out

        adv_out = {}
        for aid, adv in st["advisories"].items():
            if not isinstance(adv, dict):
                raise vfail("invalid document")
            events = []
            if not isinstance(adv.get("events", []), list):
                raise vfail("invalid document")
            for ev in adv.get("events", []):
                if not isinstance(ev, dict):
                    raise vfail("invalid document")
                e = copy.deepcopy(ev)
                if not is_int(e.get("seq", 0)) or e.get("seq", 0) < 0:
                    raise vfail("invalid document")
                e.setdefault("seq", 0)
                max_seq = max(max_seq, e["seq"])
                events.append(e)
            a = {
                "advisory_id": aid,
                "ecosystem": adv.get("ecosystem", "plain"),
                "package": adv.get("package"),
                "base_ranges": copy.deepcopy(
                    adv.get("base_ranges", adv.get("ranges", []))),
                "base_severity": adv.get(
                    "base_severity", adv.get("severity", 0)),
                "likelihood": adv.get("likelihood", 0),
                "published_day": adv.get("published_day", 0),
                "published_seq": adv.get("published_seq", 0),
                "events": events,
                "exploited_day": adv.get("exploited_day"),
                "exploited_seq": adv.get("exploited_seq", 0),
                "amended_day": adv.get("amended_day"),
                "withdrawn_day": adv.get("withdrawn_day"),
            }
            for field in ("published_seq", "exploited_seq"):
                if not is_int(a[field]) or a[field] < 0:
                    raise vfail("invalid document")
                max_seq = max(max_seq, a[field])
            adv_out[aid] = a
        out["advisories"] = adv_out

        base_seq = st.get("seq", 0)
        if not is_int(base_seq) or base_seq < 0:
            raise vfail("invalid document")
        out["seq"] = max(base_seq, max_seq)
        out["acceptances"] = []
        out["accepted_days"] = []
        out["baselines"] = []
        out["import_floor"] = st["day"]
        out["scan_floor"] = st["day"]
        return out

    def do_reset(self, body):
        check_obj(body, {"teams", "deployments", "feed_token", "scanner_token",
                         "ops_token"})
        check_required(body, {"teams", "deployments", "feed_token",
                              "scanner_token", "ops_token"})
        teams = body["teams"]
        deployments = body["deployments"]
        if not isinstance(teams, list) or not isinstance(deployments, list):
            raise vfail("teams and deployments must be lists")
        seen_ids = set()
        seen_tokens = set()
        team_tokens = {}
        for t in teams:
            check_obj(t, {"team_id", "token"})
            check_required(t, {"team_id", "token"})
            tid = t["team_id"]
            tok = t["token"]
            if not valid_id(tid):
                raise vfail("invalid team_id")
            if not is_str(tok) or tok == "":
                raise vfail("invalid token")
            if tid in seen_ids:
                raise vfail("duplicate id")
            if tok in seen_tokens:
                raise vfail("duplicate token")
            seen_ids.add(tid)
            seen_tokens.add(tok)
            team_tokens[tid] = tok
        parsed_deps = {}
        for dep in deployments:
            check_obj(dep, {"deployment_id", "team_id", "criticality",
                            "windows"})
            check_required(dep, {"deployment_id", "team_id", "criticality",
                                 "windows"})
            did = dep["deployment_id"]
            if not valid_id(did):
                raise vfail("invalid deployment_id")
            if did in seen_ids:
                raise vfail("duplicate id")
            seen_ids.add(did)
            if not is_str(dep["team_id"]) or dep["team_id"] not in team_tokens:
                raise vfail("unknown team reference")
            crit = require_int_range(dep["criticality"], 1, 5, "criticality")
            windows = require_windows(dep["windows"])
            parsed_deps[did] = {
                "team_id": dep["team_id"],
                "criticality": crit,
                "windows": windows,
                "changes": [],
                "scans": [],
            }
        feed = body["feed_token"]
        scanner = body["scanner_token"]
        ops = body["ops_token"]
        for name, tok in (("feed_token", feed), ("scanner_token", scanner),
                          ("ops_token", ops)):
            if not is_str(tok) or tok == "":
                raise vfail("invalid %s" % name)
            if tok in seen_tokens:
                raise vfail("duplicate token")
            seen_tokens.add(tok)

        st = empty_state()
        for tid in team_tokens:
            st["teams"][tid] = {}
        st["tokens"][feed] = "feed"
        st["tokens"][scanner] = "scanner"
        st["tokens"][ops] = "ops"
        for tid, tok in team_tokens.items():
            st["tokens"][tok] = "team:" + tid
        st["all_tokens"] = sorted(seen_tokens)
        st["deployments"] = parsed_deps
        self.state = st
        self._open_cache = {}
        self.persist()

    def export_doc(self):
        recs = self.compute_open(self.d(), None)
        views = self.build_exposure_views(recs, self.d(), None)
        return {"format": FORMAT, "version": FORMAT_VERSION,
                "state": copy.deepcopy(self.state), "exposures": views}

    def do_import(self, body):
        if not isinstance(body, dict):
            raise vfail("invalid document")
        fmt = body.get("format")
        try:
            if fmt == FORMAT:
                st = body.get("state")
                if not self._valid_state(st):
                    raise vfail("invalid document")
                state = copy.deepcopy(st)
            elif fmt == STAGE3_FORMAT:
                state = self._convert_stage3(body.get("state"))
                if not self._valid_state(state):
                    raise vfail("invalid document")
            elif fmt == STAGE2_FORMAT:
                state = self._convert_stage2(body.get("state"))
                if not self._valid_state(state):
                    raise vfail("invalid document")
            elif fmt == STAGE1_FORMAT:
                s2 = self._convert_stage1(body.get("state"))
                state = self._convert_stage2(s2)
                state["import_floor"] = None
                state["scan_floor"] = None
                if not self._valid_state(state):
                    raise vfail("invalid document")
            else:
                raise vfail("foreign document")
        except ApiError:
            raise
        except (KeyError, TypeError, ValueError, AttributeError):
            raise vfail("invalid document")
        self.state = state
        self._open_cache = {}
        self.persist()


# ---------------------------------------------------------------------------
# Dashboard page
# ---------------------------------------------------------------------------

DASHBOARD_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Exposure dashboard</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 1.5rem; color: #111; }
  .hidden { display: none !important; }
  .exposure-row { padding: .2rem 0; border-bottom: 1px solid #eee; }
  .exposure-row span { margin-right: .75rem; }
  #dashboard-error { color: #b00020; font-weight: 600; margin: .5rem 0; }
  .summary span { margin-right: 1.25rem; }
</style>
</head>
<body>
<h1>Exposure</h1>
<p>
  <label>Ops token
    <input id="tok" data-testid="dashboard-token" type="password"
           autocomplete="off" size="36">
  </label>
  <button id="open" data-testid="dashboard-open">Open</button>
  <button id="refresh" data-testid="dashboard-refresh">Refresh</button>
</p>
<div id="err" data-testid="dashboard-error" class="hidden"></div>
<p>
  <label>Ecosystem
    <select id="eco" data-testid="exposures-ecosystem">
      <option value="">every ecosystem</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </label>
</p>
<section id="fleet" class="hidden">
  <h2>Summary</h2>
  <div class="summary">
    <span>Day: <b data-testid="summary-day" id="s-day">0</b></span>
    <span>Open exposures: <b data-testid="summary-open-exposures" id="s-open">0</b></span>
    <span>Overdue: <b data-testid="summary-overdue" id="s-overdue">0</b></span>
    <span>Exploited open: <b data-testid="summary-exploited-open" id="s-exp">0</b></span>
    <span>Risk: <b data-testid="summary-risk" id="s-risk">0</b></span>
  </div>
  <h2>Exposures</h2>
  <div data-testid="exposures" id="exposures"></div>
</section>
<script>
(function () {
  var tokEl = document.getElementById('tok');
  var errEl = document.getElementById('err');
  var fleetEl = document.getElementById('fleet');
  var ecoEl = document.getElementById('eco');
  var expEl = document.getElementById('exposures');
  var opened = false;

  function showError(msg) {
    errEl.textContent = msg;
    errEl.classList.remove('hidden');
    fleetEl.classList.add('hidden');
    expEl.innerHTML = '';
    opened = false;
  }

  function clearError() {
    errEl.textContent = '';
    errEl.classList.add('hidden');
  }

  function setText(id, value) {
    document.getElementById(id).textContent = String(value);
  }

  function rowFor(e) {
    var row = document.createElement('div');
    row.className = 'exposure-row';
    row.setAttribute('data-testid',
                     'exposure-' + e.deployment_id + '/' + e.advisory_id);
    function cell(testid, text) {
      var span = document.createElement('span');
      span.setAttribute('data-testid', testid);
      span.textContent = text;
      row.appendChild(span);
      return span;
    }
    var base = 'exposure-' + e.deployment_id + '/' + e.advisory_id;
    cell(base + '-package', e.ecosystem + ' ' + e.package);
    cell(base + '-version', e.version);
    cell(base + '-due', String(e.fix_by));
    var state = e.exploited ? 'exploited' : (e.overdue ? 'overdue' : 'open');
    cell(base + '-state', state);
    return row;
  }

  function renderExposures(list) {
    expEl.innerHTML = '';
    list.forEach(function (e) { expEl.appendChild(rowFor(e)); });
  }

  async function load() {
    clearError();
    var token = tokEl.value;
    var eco = ecoEl.value;
    var headers = { 'Authorization': 'Bearer ' + token };
    var summaryRes, expRes;
    try {
      summaryRes = await fetch('/summary', { headers: headers });
    } catch (err) {
      showError('Request failed.');
      return;
    }
    if (!summaryRes.ok) {
      showError('The token was rejected.');
      return;
    }
    var summary = await summaryRes.json();
    var q = '/exposures?limit=50';
    if (eco) { q += '&ecosystem=' + encodeURIComponent(eco); }
    try {
      expRes = await fetch(q, { headers: headers });
    } catch (err) {
      showError('Request failed.');
      return;
    }
    if (!expRes.ok) {
      showError('The token was rejected.');
      return;
    }
    var data = await expRes.json();
    setText('s-day', summary.day);
    setText('s-open', summary.open_exposures);
    setText('s-overdue', summary.overdue);
    setText('s-exp', summary.exploited_open);
    setText('s-risk', summary.risk);
    renderExposures(data.exposures);
    fleetEl.classList.remove('hidden');
    opened = true;
  }

  document.getElementById('open').addEventListener('click', load);
  document.getElementById('refresh').addEventListener('click', load);
  ecoEl.addEventListener('change', function () {
    if (opened) { load(); }
  });
})();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "Exposure/4.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    # -- plumbing -----------------------------------------------------------
    def _send(self, status, body):
        if status == 204 or body is None:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_html(self, html):
        data = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_raw(self):
        length = self.headers.get("Content-Length")
        if length is None:
            return b""
        try:
            n = int(length)
        except ValueError:
            raise vfail("invalid content length")
        if n < 0:
            raise vfail("invalid content length")
        return self.rfile.read(n) if n else b""

    def _read_body(self):
        raw = getattr(self, "_raw_body", b"")
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise vfail("malformed body")

    def _dispatch(self, method):
        svc = self.server.service
        split = urlsplit(self.path)
        path = split.path
        query = parse_qs(split.query, keep_blank_values=True)

        if path == "/health" and method == "GET":
            return 200, {"status": "ok"}
        if path == "/dashboard" and method == "GET":
            return "__html__", DASHBOARD_HTML
        if path == "/_test/reset" and method == "POST":
            body = self._read_body()
            svc.do_reset(body)
            return 204, None
        if path == "/_test/export" and method == "GET":
            return 200, svc.export_doc()
        if path == "/_test/import" and method == "POST":
            body = self._read_body()
            svc.do_import(body)
            return 204, None

        if path == "/tokens" and method == "POST":
            return self._post_tokens()
        if path == "/releases" and method == "POST":
            return self._post_releases()
        if path == "/advisories" and method == "POST":
            return self._post_advisories()
        if path == "/plans" and method == "POST":
            return self._post_plans()
        if path == "/yanks" and method == "POST":
            return self._post_yanks()
        if path == "/freezes" and method == "POST":
            return self._post_freezes()
        if path == "/acceptances" and method == "POST":
            return self._post_acceptances()
        if path == "/exposures" and method == "GET":
            return self._get_exposures(query)
        if path == "/summary" and method == "GET":
            return self._get_summary(query)

        m = re.match(r"^/advisories/([^/]+)/amendments$", path)
        if m and method == "POST":
            return self._post_amendment(unquote(m.group(1)))
        m = re.match(r"^/advisories/([^/]+)/withdrawal$", path)
        if m and method == "POST":
            return self._post_withdrawal(unquote(m.group(1)))
        m = re.match(r"^/advisories/([^/]+)/exploited$", path)
        if m and method == "POST":
            return self._post_exploited(unquote(m.group(1)))
        m = re.match(r"^/advisories/([^/]+)$", path)
        if m and method == "GET":
            return self._get_advisory(unquote(m.group(1)))
        m = re.match(r"^/deployments/([^/]+)/scans$", path)
        if m and method == "POST":
            return self._post_scan(unquote(m.group(1)))
        m = re.match(r"^/deployments/([^/]+)/changes$", path)
        if m and method == "POST":
            return self._post_change(unquote(m.group(1)))
        m = re.match(r"^/deployments/([^/]+)$", path)
        if m and method == "GET":
            return self._get_deployment(unquote(m.group(1)), query)

        raise ApiError(404, "not_found", "no such resource")

    def _handle(self, method):
        try:
            self._raw_body = self._read_raw()
            with self.server.service.lock:
                status, body = self._dispatch(method)
        except ApiError as e:
            status = e.status
            body = {"error": {"code": e.code, "message": e.message}}
        except Exception as e:  # pragma: no cover - defensive
            status = 500
            body = {"error": {"code": "internal_error", "message": str(e)}}
        if status == "__html__":
            self._send_html(body)
        else:
            self._send(status, body)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def do_DELETE(self):
        self._handle("DELETE")

    # -- auth ---------------------------------------------------------------
    def _identity(self):
        auth = self.headers.get("Authorization")
        if not auth or not auth.startswith("Bearer "):
            raise ApiError(401, "unauthenticated", "missing bearer token")
        token = auth[len("Bearer "):]
        ident = self.server.service.state["tokens"].get(token)
        if ident is None:
            raise ApiError(401, "unauthenticated", "unknown token")
        return ident

    @staticmethod
    def _require(ident, allowed):
        if ident not in allowed:
            raise ApiError(403, "forbidden", "not allowed")

    def _idem_check(self, ident, path, body):
        if "Idempotency-Key" not in self.headers:
            raise vfail("missing Idempotency-Key")
        key = self.headers.get("Idempotency-Key")
        if not is_str(key) or len(key) < 1 or len(key) > 200:
            raise vfail("invalid Idempotency-Key")
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
        store = self.server.service.state["idem"].get(ident, {})
        if key in store:
            rec = store[key]
            if rec["path"] != path or rec["body"] != canonical:
                raise ApiError(409, "idempotency_key_reuse",
                               "key reused with different request")
            return key, canonical, rec
        return key, canonical, None

    def _idem_store(self, ident, key, path, canonical, status, body):
        store = self.server.service.state["idem"].setdefault(ident, {})
        store[key] = {"path": path, "body": canonical,
                      "status": status, "response": body}
        self.server.service.persist()

    # -- query helpers ------------------------------------------------------
    @staticmethod
    def _single(query, name):
        vals = query.get(name)
        if vals is None:
            return None
        if len(vals) != 1:
            raise vfail("invalid %s" % name)
        return vals[0]

    def _parse_as_of(self, query):
        raw = self._single(query, "as_of")
        if raw is None:
            return None
        try:
            val = int(raw)
        except (TypeError, ValueError):
            raise vfail("invalid as_of")
        highest = self.server.service.d()
        if val < 0 or val > highest:
            raise vfail("as_of out of range")
        floor = self.server.service.state.get("import_floor")
        if floor is not None and val < floor:
            raise vfail("as_of before imported day")
        return val

    def _parse_known(self, query, as_of):
        raw = self._single(query, "known")
        if raw is None:
            return None
        if as_of is None:
            raise vfail("known requires as_of")
        try:
            val = int(raw)
        except (TypeError, ValueError):
            raise vfail("invalid known")
        highest = self.server.service.d()
        if val < as_of or val > highest:
            raise vfail("known out of range")
        floor = self.server.service.state.get("import_floor")
        if floor is not None and val < floor:
            raise vfail("known before imported day")
        return val

    def _known_seq_limit(self, known):
        if known is None:
            return None
        for seq, day in self.server.service.state.get("accepted_days", []):
            if day > known:
                return seq
        return None

    # -- endpoints ----------------------------------------------------------
    def _post_tokens(self):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"ops"})
        body = self._read_body()
        check_obj(body, {"token", "day", "team_id", "role", "feed", "scanner"})
        check_required(body, {"token", "day"})
        if not is_str(body["token"]) or body["token"] == "":
            raise vfail("invalid token")
        day = require_day(body["day"])

        designators = [k for k in ("role", "feed", "scanner") if k in body]
        if len(designators) > 1:
            raise vfail("exactly one target required")
        if "role" in body:
            r = body["role"]
            if r == "feed":
                target_kind = "feed"
            elif r == "scanner":
                target_kind = "scanner"
            elif r == "team":
                target_kind = "team"
            else:
                raise vfail("invalid role")
        elif "feed" in body:
            target_kind = "feed"
        elif "scanner" in body:
            target_kind = "scanner"
        else:
            target_kind = "team"

        target_team = None
        if target_kind == "team":
            if "team_id" not in body or not valid_id(body.get("team_id")):
                raise vfail("team_id required")
            target_team = body["team_id"]
        else:
            if body.get("team_id") is not None:
                raise vfail("team_id not allowed for this role")

        path = "POST /tokens"
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            if target_kind == "team":
                if target_team not in svc.state["teams"]:
                    raise ApiError(404, "not_found", "unknown team")
                new_ident = "team:" + target_team
            else:
                new_ident = target_kind
            if body["token"] in set(svc.state["all_tokens"]):
                raise ApiError(409, "token_taken", "token already used")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        token = body["token"]
        for t in [t for t, i in svc.state["tokens"].items() if i == new_ident]:
            del svc.state["tokens"][t]
        svc.state["tokens"][token] = new_ident
        svc.state["all_tokens"].append(token)
        svc.record_accept(day)
        resp = {"token": {"team_id": target_team, "day": day}}
        self._idem_store(ident, key, path, canonical, 200, resp)
        return 200, resp

    def _post_releases(self):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"feed"})
        body = self._read_body()
        check_obj(body, {"package", "version", "day", "ecosystem", "requires"})
        check_required(body, {"package", "version", "day"})
        ecosystem = require_ecosystem(body)
        package = require_name(body["package"])
        version = body["version"]
        parse_version(ecosystem, version)
        day = require_day(body["day"])
        requires = []
        if "requires" in body:
            requires = require_requires(ecosystem, package, body["requires"])

        path = "POST /releases"
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            k = pkgkey(ecosystem, package)
            target = parse_version(ecosystem, version)
            for rel in svc.state["releases"].get(k, []):
                if cmp_parsed(ecosystem,
                              parse_version(ecosystem, rel["version"]),
                              target) == 0:
                    raise ApiError(409, "already_released", "already released")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        svc.state["releases"].setdefault(k, []).append(
            {"ecosystem": ecosystem, "package": package, "version": version,
             "day": day, "yanked": False,
             "requires": copy.deepcopy(requires)})
        svc.record_accept(day)
        resp = {"release": {"ecosystem": ecosystem, "package": package,
                            "version": version, "day": day,
                            "requires": copy.deepcopy(requires)}}
        self._idem_store(ident, key, path, canonical, 201, resp)
        return 201, resp

    def _post_advisories(self):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"feed"})
        body = self._read_body()
        check_obj(body, {"advisory_id", "package", "ranges", "severity",
                         "likelihood", "day", "ecosystem"})
        check_required(body, {"advisory_id", "package", "ranges", "severity",
                              "likelihood", "day"})
        ecosystem = require_ecosystem(body)
        advisory_id = require_id(body["advisory_id"], "advisory_id")
        package = require_name(body["package"])
        ranges = require_ranges(ecosystem, body["ranges"])
        severity = require_int_range(body["severity"], 0, 100, "severity")
        likelihood = require_int_range(body["likelihood"], 0, 1000,
                                       "likelihood")
        day = require_day(body["day"])

        path = "POST /advisories"
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            if advisory_id in svc.state["advisories"]:
                raise ApiError(409, "already_exists", "advisory exists")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        seq = svc.record_accept(day)
        adv = {
            "advisory_id": advisory_id,
            "ecosystem": ecosystem,
            "package": package,
            "base_ranges": copy.deepcopy(ranges),
            "base_severity": severity,
            "likelihood": likelihood,
            "published_day": day,
            "published_seq": seq,
            "events": [],
            "exploited_day": None,
            "exploited_seq": 0,
            "amended_day": None,
            "withdrawn_day": None,
        }
        svc.state["advisories"][advisory_id] = adv
        resp = {"advisory": svc.advisory_view(adv)}
        self._idem_store(ident, key, path, canonical, 201, resp)
        return 201, resp

    def _get_advisory(self, advisory_id):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"ops"})
        adv = svc.state["advisories"].get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", "unknown advisory")
        return 200, {"advisory": svc.advisory_view(adv)}

    def _post_amendment(self, advisory_id):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"feed"})
        adv = svc.state["advisories"].get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", "unknown advisory")
        body = self._read_body()
        check_obj(body, {"day", "ranges", "severity"})
        check_required(body, {"day"})
        if "ranges" not in body and "severity" not in body:
            raise vfail("ranges or severity required")
        day = require_day(body["day"])
        new_ranges = None
        if "ranges" in body:
            new_ranges = require_ranges(adv["ecosystem"], body["ranges"])
        new_severity = None
        if "severity" in body:
            new_severity = require_int_range(body["severity"], 0, 100,
                                             "severity")

        path = "POST /advisories/%s/amendments" % advisory_id
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            if adv.get("withdrawn_day") is not None:
                raise ApiError(409, "withdrawn", "advisory withdrawn")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        seq = svc.record_accept(day)
        ev = {"seq": seq, "day": day, "type": "amend"}
        if new_ranges is not None:
            ev["ranges"] = copy.deepcopy(new_ranges)
        if new_severity is not None:
            ev["severity"] = new_severity
        adv["events"].append(ev)
        adv["amended_day"] = day
        resp = {"advisory": svc.advisory_view(adv)}
        self._idem_store(ident, key, path, canonical, 200, resp)
        return 200, resp

    def _post_withdrawal(self, advisory_id):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"feed"})
        adv = svc.state["advisories"].get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", "unknown advisory")
        body = self._read_body()
        check_obj(body, {"day"})
        check_required(body, {"day"})
        day = require_day(body["day"])

        path = "POST /advisories/%s/withdrawal" % advisory_id
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            if adv.get("withdrawn_day") is not None:
                raise ApiError(409, "withdrawn", "advisory withdrawn")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        seq = svc.record_accept(day)
        adv["events"].append({"seq": seq, "day": day, "type": "withdraw"})
        adv["withdrawn_day"] = day
        resp = {"advisory": svc.advisory_view(adv)}
        self._idem_store(ident, key, path, canonical, 200, resp)
        return 200, resp

    def _post_exploited(self, advisory_id):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"feed"})
        adv = svc.state["advisories"].get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", "unknown advisory")
        body = self._read_body()
        check_obj(body, {"day", "since"})
        check_required(body, {"day"})
        day = require_day(body["day"])
        since = None
        if "since" in body:
            if not is_int(body["since"]) or body["since"] < 0 or \
                    body["since"] > day:
                raise vfail("since must be an integer between 0 and day")
            since = body["since"]

        path = "POST /advisories/%s/exploited" % advisory_id
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            if adv.get("withdrawn_day") is not None:
                raise ApiError(409, "withdrawn", "advisory withdrawn")
            if adv["exploited_day"] is not None:
                raise ApiError(409, "already_exploited", "already exploited")
            if since is not None and since < adv["published_day"]:
                raise ApiError(409, "before_publication",
                               "exploited since before publication")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        seq = svc.record_accept(day)
        adv["exploited_day"] = since if since is not None else day
        adv["exploited_seq"] = seq
        resp = {"advisory": svc.advisory_view(adv)}
        self._idem_store(ident, key, path, canonical, 200, resp)
        return 200, resp

    def _post_scan(self, deployment_id):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"scanner"})
        dep = svc.state["deployments"].get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        body = self._read_body()
        check_obj(body, {"day", "packages"})
        check_required(body, {"day", "packages"})
        day = require_day(body["day"])
        packages_raw = body["packages"]
        if not isinstance(packages_raw, list):
            raise vfail("packages must be a list")
        seen = set()
        packages = []
        for p in packages_raw:
            check_obj(p, {"package", "version", "ecosystem"})
            check_required(p, {"package", "version"})
            eco = require_ecosystem(p)
            name = require_name(p["package"])
            version = p["version"]
            parse_version(eco, version)
            ident_key = (eco, name)
            if ident_key in seen:
                raise vfail("duplicate package")
            seen.add(ident_key)
            packages.append({"ecosystem": eco, "package": name,
                             "version": version})

        path = "POST /deployments/%s/scans" % deployment_id
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            highest = svc.state["day"]
            floor = svc.state.get("scan_floor")
            if day < highest:
                if day < highest - 14:
                    raise ApiError(409, "stale_time", "day is in the past")
                if floor is not None and day < floor:
                    raise ApiError(409, "stale_time",
                                   "scan before imported day")
            for p in packages:
                if svc.find_release(p["ecosystem"], p["package"],
                                    p["version"]) is None:
                    raise ApiError(409, "unknown_release", "unknown release")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        packages.sort(key=lambda p: (p["ecosystem"], p["package"]))
        seq = svc.record_accept(day)
        dep["scans"].append({"day": day, "seq": seq,
                             "packages": packages})
        resp = {"deployment": svc.deployment_view(deployment_id, svc.d())}
        self._idem_store(ident, key, path, canonical, 200, resp)
        return 200, resp

    def _get_deployment(self, deployment_id, query):
        svc = self.server.service
        ident = self._identity()
        if ident == "ops":
            pass
        elif ident.startswith("team:"):
            dep = svc.state["deployments"].get(deployment_id)
            if dep is None or ident != "team:" + dep["team_id"]:
                raise ApiError(404, "not_found", "unknown deployment")
        else:
            raise ApiError(403, "forbidden", "not allowed")
        dep = svc.state["deployments"].get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        as_of = self._parse_as_of(query)
        if as_of is None:
            as_of = svc.d()
        return 200, {"deployment": svc.deployment_view(deployment_id, as_of)}

    def _post_change(self, deployment_id):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"ops"})
        dep = svc.state["deployments"].get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        body = self._read_body()
        check_obj(body, {"day", "criticality", "windows"})
        check_required(body, {"day"})
        if "criticality" not in body and "windows" not in body:
            raise vfail("criticality or windows required")
        day = require_day(body["day"])
        change = {"day": day}
        if "criticality" in body:
            change["criticality"] = require_int_range(
                body["criticality"], 1, 5, "criticality")
        if "windows" in body:
            change["windows"] = require_windows(body["windows"])

        path = "POST /deployments/%s/changes" % deployment_id
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        seq = svc.record_accept(day)
        change["seq"] = seq
        dep["changes"].append(change)
        resp = {"deployment": svc.deployment_view(deployment_id, day)}
        self._idem_store(ident, key, path, canonical, 200, resp)
        return 200, resp

    def _post_yanks(self):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"feed"})
        body = self._read_body()
        check_obj(body, {"package", "version", "day", "ecosystem"})
        check_required(body, {"package", "version", "day"})
        ecosystem = require_ecosystem(body)
        package = require_name(body["package"])
        version = body["version"]
        parse_version(ecosystem, version)
        day = require_day(body["day"])

        path = "POST /yanks"
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            rel = svc.find_release(ecosystem, package, version)
            if rel is None:
                raise ApiError(409, "unknown_release", "unknown release")
            if rel.get("yanked"):
                raise ApiError(409, "already_yanked", "already yanked")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        rel["yanked"] = True
        svc.record_accept(day)
        resp = {"yank": {"ecosystem": rel["ecosystem"],
                         "package": rel["package"],
                         "version": rel["version"], "day": day}}
        self._idem_store(ident, key, path, canonical, 200, resp)
        return 200, resp

    def _post_freezes(self):
        svc = self.server.service
        ident = self._identity()
        if ident != "ops" and not ident.startswith("team:"):
            raise ApiError(403, "forbidden", "not allowed")
        body = self._read_body()
        check_obj(body, {"deployment_id", "from", "until", "day"})
        check_required(body, {"deployment_id", "from", "until", "day"})
        deployment_id = require_id(body["deployment_id"], "deployment_id")
        day = require_day(body["day"])
        start = require_day(body["from"])
        until = require_day(body["until"])
        if start < day:
            raise vfail("from must be at least day")
        if until < start:
            raise vfail("until must be at least from")

        path = "POST /freezes"
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            dep = svc.state["deployments"].get(deployment_id)
            if dep is None:
                raise ApiError(404, "not_found", "unknown deployment")
            if ident.startswith("team:") and \
                    dep["team_id"] != ident[len("team:"):]:
                raise ApiError(404, "not_found", "unknown deployment")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        svc.record_accept(day)
        freeze = {"deployment_id": deployment_id, "from": start,
                  "until": until, "day": day}
        svc.state["freezes"].append(freeze)
        resp = {"freeze": dict(freeze)}
        self._idem_store(ident, key, path, canonical, 201, resp)
        return 201, resp

    def _post_acceptances(self):
        svc = self.server.service
        ident = self._identity()
        if ident != "ops" and not ident.startswith("team:"):
            raise ApiError(403, "forbidden", "not allowed")
        body = self._read_body()
        check_obj(body, {"deployment_id", "advisory_id", "until", "day"})
        check_required(body, {"deployment_id", "advisory_id", "until", "day"})
        deployment_id = require_id(body["deployment_id"], "deployment_id")
        advisory_id = require_id(body["advisory_id"], "advisory_id")
        day = require_day(body["day"])
        until = require_day(body["until"])
        if until < day:
            raise vfail("until must be at least day")

        path = "POST /acceptances"
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            dep = svc.state["deployments"].get(deployment_id)
            if dep is None:
                raise ApiError(404, "not_found", "unknown deployment")
            if ident.startswith("team:") and \
                    dep["team_id"] != ident[len("team:"):]:
                raise ApiError(404, "not_found", "unknown deployment")
            open_now = {(r["deployment_id"], r["advisory_id"])
                        for r in svc.compute_open(day)}
            if (deployment_id, advisory_id) not in open_now:
                raise ApiError(409, "not_exposed", "no open exposure")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        seq = svc.record_accept(day)
        acc = {"deployment_id": deployment_id, "advisory_id": advisory_id,
               "from": day, "until": until, "day": day, "seq": seq}
        svc.state["acceptances"].append(acc)
        resp = {"acceptance": {"deployment_id": deployment_id,
                               "advisory_id": advisory_id,
                               "from": day, "until": until}}
        self._idem_store(ident, key, path, canonical, 201, resp)
        return 201, resp

    def _get_exposures(self, query):
        svc = self.server.service
        ident = self._identity()
        if ident == "ops":
            team_filter = None
        elif ident.startswith("team:"):
            team_filter = ident[len("team:"):]
        else:
            raise ApiError(403, "forbidden", "not allowed")

        dep_filter = None
        if "deployment_id" in query:
            dep_filter = self._single(query, "deployment_id")
            dep = svc.state["deployments"].get(dep_filter)
            if dep is None:
                raise ApiError(404, "not_found", "unknown deployment")
            if team_filter is not None and dep["team_id"] != team_filter:
                raise ApiError(404, "not_found", "unknown deployment")

        eco_filter = None
        if "ecosystem" in query:
            raw_eco = self._single(query, "ecosystem")
            if raw_eco != "":
                if raw_eco not in ECOSYSTEMS:
                    raise vfail("invalid ecosystem")
                eco_filter = raw_eco

        limit = 100
        if "limit" in query:
            raw = self._single(query, "limit")
            try:
                limit = int(raw)
            except ValueError:
                raise vfail("invalid limit")
            if limit < 1 or limit > 500:
                raise vfail("invalid limit")

        after = None
        if "after" in query:
            raw = self._single(query, "after")
            parts = raw.split("/")
            if len(parts) != 2 or not valid_id(parts[0]) \
                    or not valid_id(parts[1]):
                raise vfail("invalid after")
            after = (parts[0], parts[1])

        as_of = self._parse_as_of(query)
        known = self._parse_known(query, as_of)

        if as_of is None:
            read_day = svc.d()
        else:
            read_day = as_of
        seq_limit = self._known_seq_limit(known)
        recs = svc.compute_open(read_day, seq_limit)
        filtered = []
        for rec in recs:
            dep_id = rec["deployment_id"]
            if team_filter is not None:
                if svc.state["deployments"][dep_id]["team_id"] != team_filter:
                    continue
            if dep_filter is not None and dep_id != dep_filter:
                continue
            if eco_filter is not None and rec["ecosystem"] != eco_filter:
                continue
            filtered.append(rec)
        filtered.sort(key=lambda r: (r["deployment_id"],
                                     r["advisory_id"]))
        if after is not None:
            filtered = [r for r in filtered
                        if (r["deployment_id"], r["advisory_id"]) > after]
        has_more = len(filtered) > limit
        page = filtered[:limit]
        views = svc.build_exposure_views(page, read_day, seq_limit)
        return 200, {"exposures": views, "has_more": has_more}

    def _get_summary(self, query):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"ops"})
        as_of = self._parse_as_of(query)
        known = self._parse_known(query, as_of)
        read_day = svc.d() if as_of is None else as_of
        seq_limit = self._known_seq_limit(known)
        return 200, svc.summary_at(read_day, seq_limit)

    def _post_plans(self):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"ops"})
        body = self._read_body()
        check_obj(body, {"day", "slots"})
        check_required(body, {"day", "slots"})
        day = require_day(body["day"])
        slots = require_int_range(body["slots"], 0, 1000, "slots")

        path = "POST /plans"
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            if str(day) in svc.state["plans"]:
                raise ApiError(409, "already_planned", "plan exists for day")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        upgrades = svc.compute_plan(day, slots)
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        svc.record_accept(day)
        svc.state["plans"][str(day)] = plan
        resp = {"plan": plan}
        self._idem_store(ident, key, path, canonical, 201, resp)
        return 201, resp


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

class _Server(ThreadingHTTPServer):
    # The stdlib default backlog is 5, which drops connections when many
    # clients connect at once. Accept a burst of concurrent requests instead.
    request_queue_size = 1024
    daemon_threads = True


def create_server(port, state_path):
    svc = Service(state_path)
    httpd = _Server(("0.0.0.0", port), Handler)
    httpd.service = svc
    return httpd


def main():
    port = int(os.environ.get("PORT", "8080"))
    state_path = os.environ.get("STATE_PATH")
    if not state_path:
        base = os.path.dirname(os.path.abspath(__file__))
        state_path = os.path.join(base, "data", "state.json")
    httpd = create_server(port, state_path)
    sys.stderr.write("listening on port %d\n" % port)
    sys.stderr.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
