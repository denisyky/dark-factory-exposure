#!/usr/bin/env python3
"""Exposure stage-2 HTTP service.

Tracks what deployments run across several ecosystems, which advisories expose
them, yanks and freezes, and plans upgrades. Python standard library only.
State is persisted atomically to a JSON file so that every response already
sent stays true across an abrupt restart.
"""

import bisect
import copy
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
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")

CRANE_PART_RE = re.compile(r"^[0-9A-Za-z.+~]+$")

FORMAT = "exposure-stage2"
FORMAT_VERSION = 2
STAGE1_FORMAT = "exposure-stage1"

STATE_KEYS = {
    "day", "teams", "tokens", "all_tokens", "deployments", "releases",
    "advisories", "exposures", "plans", "idem", "freezes",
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


def cmp_version(ecosystem, a_text, b_text):
    return cmp_parsed(ecosystem, parse_version(ecosystem, a_text),
                      parse_version(ecosystem, b_text))


def version_eq(ecosystem, a_text, b_text):
    return cmp_version(ecosystem, a_text, b_text) == 0


def version_sorter(ecosystem):
    return cmp_to_key(lambda a, b: cmp_parsed(ecosystem, a[0], b[0]))


def require_ranges(ecosystem, x):
    if not isinstance(x, list) or len(x) < 1 or len(x) > 10:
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
            if cmp_version(ecosystem, intro, fixed) >= 0:
                raise vfail("introduced must be older than fixed")
        out.append({"introduced": intro, "fixed": fixed})
    return out


def in_ranges_parsed(ecosystem, vparsed, ranges):
    for intro, fixed in ranges:
        if intro is not None and cmp_parsed(ecosystem, vparsed, intro) < 0:
            continue
        if fixed is not None and cmp_parsed(ecosystem, vparsed, fixed) >= 0:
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
        "teams": {},
        "tokens": {},
        "all_tokens": [],
        "deployments": {},
        "releases": {},
        "advisories": {},
        "exposures": [],
        "plans": {},
        "idem": {},
        "freezes": [],
    }


class Service:
    def __init__(self, state_path):
        self.state_path = state_path
        self.lock = threading.RLock()
        self.state = empty_state()
        self.open_index = {}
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
                self._rebuild_index()

    def _rebuild_index(self):
        self.open_index = {}
        for rec in self.state.get("exposures", []):
            if rec.get("closed_day") is None:
                self.open_index[(rec["deployment_id"], rec["advisory_id"])] = rec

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

    def effective(self, dep, day):
        crit = dep["criticality"]
        windows = dep["windows"]
        for ch in dep["changes"]:
            if ch["day"] <= day:
                if "criticality" in ch:
                    crit = ch["criticality"]
                if "windows" in ch:
                    windows = ch["windows"]
        return crit, windows

    def windows_include(self, dep, day):
        _, windows = self.effective(dep, day)
        return (day % 7) in windows

    def dep_packages(self, dep):
        return {(p["ecosystem"], p["package"]): p["version"]
                for p in dep["packages"]}

    def frozen(self, dep_id, day):
        for fz in self.state.get("freezes", []):
            if fz["deployment_id"] == dep_id and fz["from"] <= day <= fz["until"]:
                return True
        return False

    def weight(self, exposure, day):
        dep = self.state["deployments"][exposure["deployment_id"]]
        adv = self.state["advisories"][exposure["advisory_id"]]
        crit, _ = self.effective(dep, day)
        w = crit * adv["severity"]
        ed = adv["exploited_day"]
        if ed is not None and ed <= day:
            w *= 10
        if day > exposure["fix_by"]:
            w *= 5
        return w

    def _pv(self, ecosystem, text):
        return parse_version(ecosystem, text)

    # -- exposure maintenance ----------------------------------------------
    def _open_exposure(self, dep_id, adv, version, day):
        rec = {
            "deployment_id": dep_id,
            "advisory_id": adv["advisory_id"],
            "ecosystem": adv["ecosystem"],
            "package": adv["package"],
            "version": version,
            "opened_day": day,
            "fix_by": day + fix_bucket(adv["severity"]),
            "closed_day": None,
        }
        self.state["exposures"].append(rec)
        self.open_index[(dep_id, adv["advisory_id"])] = rec
        return rec

    def _holds(self, adv, version):
        eco = adv["ecosystem"]
        ranges = []
        for rg in adv["ranges"]:
            intro = rg["introduced"]
            fixed = rg["fixed"]
            ranges.append(
                (self._pv(eco, intro) if intro is not None else None,
                 self._pv(eco, fixed) if fixed is not None else None))
        return in_ranges_parsed(eco, self._pv(eco, version), ranges)

    def recompute_deployment(self, dep_id, day):
        dep = self.state["deployments"][dep_id]
        running = self.dep_packages(dep)
        for adv_id, adv in self.state["advisories"].items():
            key = (dep_id, adv_id)
            rec = self.open_index.get(key)
            version = running.get((adv["ecosystem"], adv["package"]))
            holds = version is not None and self._holds(adv, version)
            if holds:
                if rec is None:
                    self._open_exposure(dep_id, adv, version, day)
                else:
                    rec["version"] = version
            else:
                if rec is not None:
                    rec["closed_day"] = day
                    del self.open_index[key]

    def open_advisory(self, adv_id, day):
        adv = self.state["advisories"][adv_id]
        for dep_id, dep in self.state["deployments"].items():
            key = (dep_id, adv_id)
            if key in self.open_index:
                continue
            version = self.dep_packages(dep).get(
                (adv["ecosystem"], adv["package"]))
            if version is not None and self._holds(adv, version):
                self._open_exposure(dep_id, adv, version, day)

    # -- views --------------------------------------------------------------
    def deployment_view(self, dep_id, as_of):
        dep = self.state["deployments"][dep_id]
        crit, windows = self.effective(dep, as_of)
        packages = sorted(dep["packages"],
                          key=lambda p: (p["ecosystem"], p["package"]))
        return {
            "deployment_id": dep_id,
            "team_id": dep["team_id"],
            "criticality": crit,
            "windows": list(windows),
            "packages": [{"ecosystem": p["ecosystem"],
                          "package": p["package"],
                          "version": p["version"]} for p in packages],
            "last_scan_day": dep["last_scan_day"],
        }

    def advisory_view(self, adv):
        return {
            "advisory_id": adv["advisory_id"],
            "ecosystem": adv["ecosystem"],
            "package": adv["package"],
            "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                       for r in adv["ranges"]],
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"],
        }

    def exposure_view(self, rec):
        adv = self.state["advisories"][rec["advisory_id"]]
        exploited = adv["exploited_day"] is not None
        overdue = self.d() > rec["fix_by"]
        return {
            "deployment_id": rec["deployment_id"],
            "advisory_id": rec["advisory_id"],
            "ecosystem": rec["ecosystem"],
            "package": rec["package"],
            "version": rec["version"],
            "opened_day": rec["opened_day"],
            "fix_by": rec["fix_by"],
            "exploited": exploited,
            "overdue": overdue,
        }

    # -- release lookup -----------------------------------------------------
    def find_release(self, ecosystem, package, version_text):
        rels = self.state["releases"].get(pkgkey(ecosystem, package), [])
        target = self._pv(ecosystem, version_text)
        for rel in rels:
            if cmp_parsed(ecosystem, self._pv(ecosystem, rel["version"]),
                          target) == 0:
                return rel
        return None

    # -- plans --------------------------------------------------------------
    def compute_plan(self, day, slots):
        state = self.state
        deps = state["deployments"]
        advs = state["advisories"]

        # Advisories indexed by package key, with parsed range bounds.
        adv_by_pkg = {}
        parsed_ranges = {}
        for adv in advs.values():
            eco = adv["ecosystem"]
            k = pkgkey(eco, adv["package"])
            adv_by_pkg.setdefault(k, []).append(adv)
            prs = []
            for rg in adv["ranges"]:
                intro = rg["introduced"]
                fixed = rg["fixed"]
                prs.append(
                    (self._pv(eco, intro) if intro is not None else None,
                     self._pv(eco, fixed) if fixed is not None else None))
            parsed_ranges[adv["advisory_id"]] = (eco, prs)

        pkg_cache = {}
        match_cache = {}

        def pkg_info(k):
            info = pkg_cache.get(k)
            if info is None:
                eco, _ = split_pkgkey(k)
                cands = []
                for rel in state["releases"].get(k, []):
                    if rel.get("yanked"):
                        continue
                    cands.append((self._pv(eco, rel["version"]), rel["version"]))
                cands.sort(key=version_sorter(eco))
                info = (eco, cands)
                pkg_cache[k] = info
            return info

        def matchset(k, eco, vt, vp):
            key = (k, vt)
            s = match_cache.get(key)
            if s is None:
                s = set()
                for a in adv_by_pkg.get(k, []):
                    _, prs = parsed_ranges[a["advisory_id"]]
                    if in_ranges_parsed(eco, vp, prs):
                        s.add(a["advisory_id"])
                match_cache[key] = s
            return s

        dep_eff = {}
        dep_pkgs = {}
        groups = {}
        for (dep_id, adv_id), rec in self.open_index.items():
            dep = deps.get(dep_id)
            if dep is None:
                continue
            eff = dep_eff.get(dep_id)
            if eff is None:
                eff = self.effective(dep, day)
                dep_eff[dep_id] = eff
            crit, windows = eff
            if (day % 7) not in windows:
                continue
            adv = advs[adv_id]
            eco = adv["ecosystem"]
            pkg = adv["package"]
            dpk = dep_pkgs.get(dep_id)
            if dpk is None:
                dpk = self.dep_packages(dep)
                dep_pkgs[dep_id] = dpk
            current = dpk.get((eco, pkg))
            if current is None:
                continue
            key = (dep_id, eco, pkg)
            g = groups.get(key)
            if g is None:
                g = {"current": current, "exposures": [], "crit": crit}
                groups[key] = g
            w = crit * adv["severity"]
            ed = adv["exploited_day"]
            if ed is not None and ed <= day:
                w *= 10
            if day > rec["fix_by"]:
                w *= 5
            g["exposures"].append((adv_id, w))

        options = []
        for (dep_id, eco, pkg), g in groups.items():
            if self.frozen(dep_id, day):
                continue
            k = pkgkey(eco, pkg)
            _, cands = pkg_info(k)
            if not cands:
                continue
            current_p = self._pv(eco, g["current"])
            exposures = g["exposures"]
            open_advs = {aid for aid, _ in exposures}
            crit = g["crit"]
            padvs = adv_by_pkg.get(k, [])
            new_factor = {}
            for a in padvs:
                f = crit * a["severity"]
                ed = a["exploited_day"]
                if ed is not None and ed <= day:
                    f *= 10
                new_factor[a["advisory_id"]] = f
            best = None
            for vp, vt in cands:
                if cmp_parsed(eco, vp, current_p) <= 0:
                    continue
                match = matchset(k, eco, vt, vp)
                closed_weight = 0
                closed_count = 0
                for aid, w in exposures:
                    if aid not in match:
                        closed_weight += w
                        closed_count += 1
                if closed_count == 0:
                    continue
                new_weight = 0
                for a in padvs:
                    aid = a["advisory_id"]
                    if aid in open_advs:
                        continue
                    if aid in match:
                        new_weight += new_factor[aid]
                net = closed_weight - new_weight
                if best is None:
                    best = (net, closed_count, vp, vt)
                else:
                    bnet, bcount, bvp, _ = best
                    if net > bnet or (net == bnet and closed_count > bcount) \
                            or (net == bnet and closed_count == bcount
                                and cmp_parsed(eco, vp, bvp) < 0):
                        best = (net, closed_count, vp, vt)
            if best is None:
                continue
            options.append({
                "deployment_id": dep_id,
                "ecosystem": eco,
                "package": pkg,
                "version": best[3],
                "benefit": best[0],
            })

        options.sort(key=lambda o: (-o["benefit"], o["deployment_id"],
                                    o["ecosystem"], o["package"]))
        used = set()
        chosen = []
        slot_count = 0
        for o in options:
            if o["ecosystem"] == "plain":
                skey = ("plain", o["deployment_id"], o["package"], o["version"])
            else:
                skey = ("shared", o["ecosystem"], o["package"], o["version"])
            cost = 0 if skey in used else 1
            if slot_count + cost > slots:
                continue
            used.add(skey)
            slot_count += cost
            chosen.append(o)
        chosen.sort(key=lambda o: (o["deployment_id"], o["ecosystem"],
                                   o["package"]))
        return [{"deployment_id": o["deployment_id"],
                 "ecosystem": o["ecosystem"],
                 "package": o["package"],
                 "version": o["version"]} for o in chosen]

    # -- summary ------------------------------------------------------------
    def summary(self):
        day = self.d()
        open_count = 0
        overdue = 0
        exploited_open = 0
        risk = 0
        for rec in self.open_index.values():
            open_count += 1
            adv = self.state["advisories"][rec["advisory_id"]]
            if adv["exploited_day"] is not None:
                exploited_open += 1
            if day > rec["fix_by"]:
                overdue += 1
            risk += self.weight(rec, day)
        return {
            "day": day,
            "open_exposures": open_count,
            "overdue": overdue,
            "exploited_open": exploited_open,
            "risk": risk,
        }

    # -- reset / import / export -------------------------------------------
    def _valid_state(self, st):
        if not isinstance(st, dict):
            return False
        if set(st.keys()) != STATE_KEYS:
            return False
        if not is_int(st.get("day")):
            return False
        for k in ("teams", "tokens", "deployments", "releases", "advisories",
                  "plans", "idem"):
            if not isinstance(st.get(k), dict):
                return False
        for k in ("exposures", "all_tokens", "freezes"):
            if not isinstance(st.get(k), list):
                return False
        return True

    def _convert_stage1(self, st):
        if not isinstance(st, dict):
            raise vfail("invalid document")
        required = {"day", "teams", "tokens", "all_tokens", "deployments",
                    "releases", "advisories", "exposures", "plans", "idem"}
        if not required.issubset(st.keys()):
            raise vfail("invalid document")
        out = copy.deepcopy(st)
        out["freezes"] = []
        newrel = {}
        for pkg, rels in st.get("releases", {}).items():
            k = pkgkey("plain", pkg)
            newrel[k] = [dict(r, ecosystem="plain", yanked=False)
                         for r in rels]
        out["releases"] = newrel
        for adv in out["advisories"].values():
            adv["ecosystem"] = "plain"
        for dep in out["deployments"].values():
            dep["packages"] = [dict(p, ecosystem="plain")
                              for p in dep["packages"]]
            dep["packages"].sort(key=lambda p: (p["ecosystem"], p["package"]))
        for ex in out["exposures"]:
            ex["ecosystem"] = "plain"
        for plan in out["plans"].values():
            for u in plan.get("upgrades", []):
                u["ecosystem"] = "plain"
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
                "packages": [],
                "last_scan_day": None,
                "changes": [],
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
        self.open_index = {}
        self.persist()

    def export_doc(self):
        return {"format": FORMAT, "version": FORMAT_VERSION,
                "state": copy.deepcopy(self.state)}

    def do_import(self, body):
        if not isinstance(body, dict):
            raise vfail("invalid document")
        fmt = body.get("format")
        if fmt == FORMAT:
            st = body.get("state")
            if not self._valid_state(st):
                raise vfail("invalid document")
            state = copy.deepcopy(st)
        elif fmt == STAGE1_FORMAT:
            state = self._convert_stage1(body.get("state"))
            if not self._valid_state(state):
                raise vfail("invalid document")
        else:
            raise vfail("foreign document")
        self.state = state
        self._rebuild_index()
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
  document.getElementById('refresh').addEventListener('click', function () {
    if (opened) { load(); } else { load(); }
  });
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
    server_version = "Exposure/2.0"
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
        if path == "/exposures" and method == "GET":
            return self._get_exposures(query)
        if path == "/summary" and method == "GET":
            return self._get_summary()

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
            return self._get_deployment(unquote(m.group(1)))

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
        target_kind = None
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
        svc.bump_day(day)
        resp = {"token": {"team_id": target_team, "day": day}}
        self._idem_store(ident, key, path, canonical, 200, resp)
        return 200, resp

    def _post_releases(self):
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

        path = "POST /releases"
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            k = pkgkey(ecosystem, package)
            target = svc._pv(ecosystem, version)
            for rel in svc.state["releases"].get(k, []):
                if cmp_parsed(ecosystem, svc._pv(ecosystem, rel["version"]),
                              target) == 0:
                    raise ApiError(409, "already_released", "already released")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        svc.state["releases"].setdefault(k, []).append(
            {"ecosystem": ecosystem, "package": package, "version": version,
             "day": day, "yanked": False})
        svc.bump_day(day)
        resp = {"release": {"ecosystem": ecosystem, "package": package,
                            "version": version, "day": day}}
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

        adv = {
            "advisory_id": advisory_id,
            "ecosystem": ecosystem,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "published_day": day,
            "exploited_day": None,
        }
        svc.state["advisories"][advisory_id] = adv
        svc.open_advisory(advisory_id, day)
        svc.bump_day(day)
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

    def _post_exploited(self, advisory_id):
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

        path = "POST /advisories/%s/exploited" % advisory_id
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            if adv["exploited_day"] is not None:
                raise ApiError(409, "already_exploited", "already exploited")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        adv["exploited_day"] = day
        svc.bump_day(day)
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
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            for p in packages:
                if svc.find_release(p["ecosystem"], p["package"],
                                    p["version"]) is None:
                    raise ApiError(409, "unknown_release", "unknown release")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        packages.sort(key=lambda p: (p["ecosystem"], p["package"]))
        dep["packages"] = packages
        dep["last_scan_day"] = day
        svc.recompute_deployment(deployment_id, day)
        svc.bump_day(day)
        resp = {"deployment": svc.deployment_view(deployment_id, day)}
        self._idem_store(ident, key, path, canonical, 200, resp)
        return 200, resp

    def _get_deployment(self, deployment_id):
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
        return 200, {"deployment": svc.deployment_view(deployment_id, svc.d())}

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

        dep["changes"].append(change)
        svc.bump_day(day)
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
        svc.bump_day(day)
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

        freeze = {"deployment_id": deployment_id, "from": start,
                  "until": until, "day": day}
        svc.state["freezes"].append(freeze)
        svc.bump_day(day)
        resp = {"freeze": dict(freeze)}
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
            if len(query["deployment_id"]) != 1:
                raise vfail("invalid deployment_id")
            dep_filter = query["deployment_id"][0]
            dep = svc.state["deployments"].get(dep_filter)
            if dep is None:
                raise ApiError(404, "not_found", "unknown deployment")
            if team_filter is not None and dep["team_id"] != team_filter:
                raise ApiError(404, "not_found", "unknown deployment")

        eco_filter = None
        if "ecosystem" in query:
            if len(query["ecosystem"]) != 1:
                raise vfail("invalid ecosystem")
            raw_eco = query["ecosystem"][0]
            if raw_eco != "":
                if raw_eco not in ECOSYSTEMS:
                    raise vfail("invalid ecosystem")
                eco_filter = raw_eco

        limit = 100
        if "limit" in query:
            if len(query["limit"]) != 1:
                raise vfail("invalid limit")
            raw = query["limit"][0]
            try:
                limit = int(raw)
            except ValueError:
                raise vfail("invalid limit")
            if limit < 1 or limit > 500:
                raise vfail("invalid limit")

        after = None
        if "after" in query:
            if len(query["after"]) != 1:
                raise vfail("invalid after")
            parts = query["after"][0].split("/")
            if len(parts) != 2 or not valid_id(parts[0]) \
                    or not valid_id(parts[1]):
                raise vfail("invalid after")
            after = (parts[0], parts[1])

        keys = []
        for (dep_id, adv_id), rec in svc.open_index.items():
            if team_filter is not None:
                if svc.state["deployments"][dep_id]["team_id"] != team_filter:
                    continue
            if dep_filter is not None and dep_id != dep_filter:
                continue
            if eco_filter is not None and rec["ecosystem"] != eco_filter:
                continue
            keys.append((dep_id, adv_id, rec))
        keys.sort(key=lambda x: (x[0], x[1]))
        if after is not None:
            keys = [k for k in keys if (k[0], k[1]) > after]
        has_more = len(keys) > limit
        page = keys[:limit]
        exposures = [svc.exposure_view(rec) for (_, _, rec) in page]
        return 200, {"exposures": exposures, "has_more": has_more}

    def _get_summary(self):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"ops"})
        return 200, svc.summary()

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
        svc.state["plans"][str(day)] = plan
        svc.bump_day(day)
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
