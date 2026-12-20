#!/usr/bin/env python3
"""Exposure stage-1 HTTP service.

Tracks what deployments run, which advisories expose them, and plans upgrades.
Python standard library only. State is persisted atomically to a JSON file so
that every response already sent stays true across an abrupt restart.
"""

import bisect
import copy
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")

FORMAT = "exposure-stage1"
FORMAT_VERSION = 1

STATE_KEYS = {
    "day", "teams", "tokens", "all_tokens", "deployments", "releases",
    "advisories", "exposures", "plans", "idem",
}


class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def vfail(message="invalid request"):
    return ApiError(422, "validation_failed", message)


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


def valid_version(s):
    return is_str(s) and VERSION_RE.match(s) is not None


def parse_version(s):
    if not valid_version(s):
        raise vfail("invalid version")
    return tuple(int(p) for p in s.split("."))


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


def require_ranges(x):
    if not isinstance(x, list) or len(x) < 1 or len(x) > 10:
        raise vfail("ranges must hold 1 to 10 entries")
    out = []
    for r in x:
        check_obj(r, {"introduced", "fixed"})
        check_required(r, {"introduced", "fixed"})
        intro = r["introduced"]
        fixed = r["fixed"]
        if intro is not None and not valid_version(intro):
            raise vfail("invalid introduced version")
        if fixed is not None and not valid_version(fixed):
            raise vfail("invalid fixed version")
        if intro is not None and fixed is not None:
            if parse_version(intro) >= parse_version(fixed):
                raise vfail("introduced must be older than fixed")
        out.append({"introduced": intro, "fixed": fixed})
    return out


# ---------------------------------------------------------------------------
# Version / range helpers
# ---------------------------------------------------------------------------

def in_range(vtuple, r):
    intro = r["introduced"]
    fixed = r["fixed"]
    if intro is not None and vtuple < parse_version(intro):
        return False
    if fixed is not None and vtuple >= parse_version(fixed):
        return False
    return True


def in_ranges(vstr, ranges):
    vtuple = parse_version(vstr)
    for r in ranges:
        if in_range(vtuple, r):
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
        return {p["package"]: p["version"] for p in dep["packages"]}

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

    def new_exposure_weight(self, dep_id, adv, day):
        dep = self.state["deployments"][dep_id]
        crit, _ = self.effective(dep, day)
        w = crit * adv["severity"]
        ed = adv["exploited_day"]
        if ed is not None and ed <= day:
            w *= 10
        return w

    # -- exposure maintenance ----------------------------------------------
    def _open_exposure(self, dep_id, adv, version, day):
        rec = {
            "deployment_id": dep_id,
            "advisory_id": adv["advisory_id"],
            "package": adv["package"],
            "version": version,
            "opened_day": day,
            "fix_by": day + fix_bucket(adv["severity"]),
            "closed_day": None,
        }
        self.state["exposures"].append(rec)
        self.open_index[(dep_id, adv["advisory_id"])] = rec
        return rec

    def recompute_deployment(self, dep_id, day):
        dep = self.state["deployments"][dep_id]
        running = self.dep_packages(dep)
        for adv_id, adv in self.state["advisories"].items():
            key = (dep_id, adv_id)
            rec = self.open_index.get(key)
            version = running.get(adv["package"])
            holds = version is not None and in_ranges(version, adv["ranges"])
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
            version = self.dep_packages(dep).get(adv["package"])
            if version is not None and in_ranges(version, adv["ranges"]):
                self._open_exposure(dep_id, adv, version, day)

    # -- views --------------------------------------------------------------
    def deployment_view(self, dep_id, as_of):
        dep = self.state["deployments"][dep_id]
        crit, windows = self.effective(dep, as_of)
        return {
            "deployment_id": dep_id,
            "team_id": dep["team_id"],
            "criticality": crit,
            "windows": list(windows),
            "packages": [{"package": p["package"], "version": p["version"]}
                         for p in sorted(dep["packages"], key=lambda p: p["package"])],
            "last_scan_day": dep["last_scan_day"],
        }

    def advisory_view(self, adv):
        return {
            "advisory_id": adv["advisory_id"],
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
            "package": rec["package"],
            "version": rec["version"],
            "opened_day": rec["opened_day"],
            "fix_by": rec["fix_by"],
            "exploited": exploited,
            "overdue": overdue,
        }

    # -- plans --------------------------------------------------------------
    def candidate_versions(self, package, current):
        out = []
        for rel in self.state["releases"].get(package, []):
            if parse_version(rel["version"]) > parse_version(current):
                out.append(rel["version"])
        out.sort(key=parse_version)
        return out

    def compute_plan(self, day, slots):
        state = self.state
        deps = state["deployments"]
        advs = state["advisories"]
        releases = state["releases"]

        # Parse each distinct version string once.
        pv_cache = {}

        def pv(s):
            t = pv_cache.get(s)
            if t is None:
                t = tuple(int(p) for p in s.split("."))
                pv_cache[s] = t
            return t

        # Index advisories by package and cache parsed range bounds.
        adv_by_pkg = {}
        for adv in advs.values():
            adv_by_pkg.setdefault(adv["package"], []).append(adv)

        ranges_cache = {}

        def adv_ranges(adv_id):
            r = ranges_cache.get(adv_id)
            if r is None:
                r = []
                for rg in advs[adv_id]["ranges"]:
                    intro = rg["introduced"]
                    fixed = rg["fixed"]
                    r.append((pv(intro) if intro is not None else None,
                              pv(fixed) if fixed is not None else None))
                ranges_cache[adv_id] = r
            return r

        def matches(vt, adv_id):
            for intro, fixed in adv_ranges(adv_id):
                if intro is not None and vt < intro:
                    continue
                if fixed is not None and vt >= fixed:
                    continue
                return True
            return False

        # Per-package: sorted releases and, per release version, the advisory
        # ids that version is in range of. Built once per package.
        pkg_cache = {}

        def pkg_info(pkg):
            info = pkg_cache.get(pkg)
            if info is None:
                parsed = sorted((pv(r["version"]), r["version"])
                                for r in releases.get(pkg, []))
                tuples = [t for t, _ in parsed]
                padvs = adv_by_pkg.get(pkg, [])
                matchsets = {}
                for vt, vs in parsed:
                    s = set()
                    for a in padvs:
                        if matches(vt, a["advisory_id"]):
                            s.add(a["advisory_id"])
                    matchsets[vs] = s
                info = (tuples, parsed, padvs, matchsets)
                pkg_cache[pkg] = info
            return info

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
            dpk = dep_pkgs.get(dep_id)
            if dpk is None:
                dpk = self.dep_packages(dep)
                dep_pkgs[dep_id] = dpk
            adv = advs[adv_id]
            pkg = adv["package"]
            current = dpk.get(pkg)
            if current is None:
                continue
            key = (dep_id, pkg)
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
        for (dep_id, pkg), g in groups.items():
            tuples, parsed, padvs, matchsets = pkg_info(pkg)
            pos = bisect.bisect_right(tuples, pv(g["current"]))
            if pos >= len(parsed):
                continue
            exposures = g["exposures"]
            open_advs = {aid for aid, _ in exposures}
            crit = g["crit"]
            new_factor = {}
            for a in padvs:
                f = crit * a["severity"]
                ed = a["exploited_day"]
                if ed is not None and ed <= day:
                    f *= 10
                new_factor[a["advisory_id"]] = f
            best = None  # (net, closed_count, version_tuple, version)
            for idx in range(pos, len(parsed)):
                cvt, cv = parsed[idx]
                match = matchsets[cv]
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
                    best = (net, closed_count, cvt, cv)
                else:
                    bnet, bcount, btup, _ = best
                    if net > bnet or (net == bnet and closed_count > bcount) \
                            or (net == bnet and closed_count == bcount and cvt < btup):
                        best = (net, closed_count, cvt, cv)
            if best is None:
                continue
            options.append({
                "deployment_id": dep_id,
                "package": pkg,
                "version": best[3],
                "benefit": best[0],
                "closed": best[1],
            })

        # Rank: higher benefit first, then lower deployment_id, then package.
        options.sort(key=lambda o: (-o["benefit"], o["deployment_id"], o["package"]))
        chosen = options[:slots]
        chosen.sort(key=lambda o: (o["deployment_id"], o["package"]))
        return [{"deployment_id": o["deployment_id"],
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
        if not isinstance(st.get("exposures"), list):
            return False
        if not isinstance(st.get("all_tokens"), list):
            return False
        return True

    def do_reset(self, body):
        # Validate completely before changing anything.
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
            check_obj(dep, {"deployment_id", "team_id", "criticality", "windows"})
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

        # Commit.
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
        if body.get("format") != FORMAT:
            raise vfail("foreign document")
        st = body.get("state")
        if not self._valid_state(st):
            raise vfail("invalid document")
        self.state = copy.deepcopy(st)
        self._rebuild_index()
        self.persist()


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "Exposure/1.0"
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
        # Drop every active token that currently maps to this caller.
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
        check_obj(body, {"package", "version", "day"})
        check_required(body, {"package", "version", "day"})
        package = require_name(body["package"])
        version = body["version"]
        if not valid_version(version):
            raise vfail("invalid version")
        day = require_day(body["day"])

        path = "POST /releases"
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            for rel in svc.state["releases"].get(package, []):
                if rel["version"] == version:
                    raise ApiError(409, "already_released", "already released")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

        svc.state["releases"].setdefault(package, []).append(
            {"version": version, "day": day})
        svc.bump_day(day)
        resp = {"release": {"package": package, "version": version, "day": day}}
        self._idem_store(ident, key, path, canonical, 201, resp)
        return 201, resp

    def _post_advisories(self):
        svc = self.server.service
        ident = self._identity()
        self._require(ident, {"feed"})
        body = self._read_body()
        check_obj(body, {"advisory_id", "package", "ranges", "severity",
                         "likelihood", "day"})
        check_required(body, {"advisory_id", "package", "ranges", "severity",
                              "likelihood", "day"})
        advisory_id = require_id(body["advisory_id"], "advisory_id")
        package = require_name(body["package"])
        ranges = require_ranges(body["ranges"])
        severity = require_int_range(body["severity"], 0, 100, "severity")
        likelihood = require_int_range(body["likelihood"], 0, 1000, "likelihood")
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
            check_obj(p, {"package", "version"})
            check_required(p, {"package", "version"})
            name = require_name(p["package"])
            version = p["version"]
            if not valid_version(version):
                raise vfail("invalid version")
            if name in seen:
                raise vfail("duplicate package")
            seen.add(name)
            packages.append({"package": name, "version": version})

        path = "POST /deployments/%s/scans" % deployment_id
        key, canonical, replay = self._idem_check(ident, path, body)
        if replay is not None:
            return replay["status"], replay["response"]

        try:
            if day < svc.state["day"]:
                raise ApiError(409, "stale_time", "day is in the past")
            for p in packages:
                rels = svc.state["releases"].get(p["package"], [])
                if not any(r["version"] == p["version"] for r in rels):
                    raise ApiError(409, "unknown_release", "unknown release")
        except ApiError as e:
            resp = {"error": {"code": e.code, "message": e.message}}
            self._idem_store(ident, key, path, canonical, e.status, resp)
            raise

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
            if len(parts) != 2 or not valid_id(parts[0]) or not valid_id(parts[1]):
                raise vfail("invalid after")
            after = (parts[0], parts[1])

        keys = []
        for (dep_id, adv_id), rec in svc.open_index.items():
            if team_filter is not None:
                if svc.state["deployments"][dep_id]["team_id"] != team_filter:
                    continue
            if dep_filter is not None and dep_id != dep_filter:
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
