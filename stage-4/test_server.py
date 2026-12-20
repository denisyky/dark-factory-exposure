#!/usr/bin/env python3
"""Tests for the stage-2 Exposure service.

Run directly:  python3 test_server.py
"""

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

import server


class Client:
    def __init__(self, base, token=None):
        self.base = base
        self.token = token
        self.counter = 0

    def _key(self):
        self.counter += 1
        return "k-%d-%d" % (id(self), self.counter)

    def request(self, method, path, body=None, token="__default__",
                key="__auto__"):
        if token == "__default__":
            token = self.token
        if key == "__auto__":
            key = self._key()
        data = None
        if body is not None:
            data = json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if token is not None:
            req.add_header("Authorization", "Bearer " + token)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if key is not None:
            req.add_header("Idempotency-Key", key)
        try:
            with urllib.request.urlopen(req) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read()
            return e.code, (json.loads(raw) if raw else None)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state_path = os.path.join(self.tmp, "state.json")
        self.httpd = server.create_server(0, self.state_path)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:%d" % self.port
        self.ops = Client(self.base, "ops-token")
        self.feed = Client(self.base, "feed-token")
        self.scanner = Client(self.base, "scanner-token")
        self.t1 = Client(self.base, "t1-token")
        self.t2 = Client(self.base, "t2-token")
        self.reset()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def reset(self):
        body = {
            "teams": [
                {"team_id": "t1", "token": "t1-token"},
                {"team_id": "t2", "token": "t2-token"},
            ],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                 "windows": [0, 3]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 5,
                 "windows": [1, 4]},
            ],
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        }
        status, _ = Client(self.base).request("POST", "/_test/reset", body,
                                              token=None)
        self.assertEqual(status, 204)

    def reset_deployments(self, deployments):
        body = {
            "teams": [
                {"team_id": "t1", "token": "t1-token"},
                {"team_id": "t2", "token": "t2-token"},
            ],
            "deployments": deployments,
            "feed_token": "feed-token",
            "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        }
        status, _ = Client(self.base).request("POST", "/_test/reset", body,
                                              token=None)
        self.assertEqual(status, 204)

    def restart(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.httpd = server.create_server(self.port, self.state_path)
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:%d" % self.port
        for c in (self.ops, self.feed, self.scanner, self.t1, self.t2):
            c.base = self.base


class TestBasics(Base):
    def test_health(self):
        status, body = Client(self.base).request("GET", "/health", token=None,
                                                   key=None)
        self.assertEqual(status, 200)

    def test_auth(self):
        c = Client(self.base, None)
        status, body = c.request("GET", "/summary", token=None, key=None)
        self.assertEqual(status, 401)
        self.assertEqual(body["error"]["code"], "unauthenticated")
        status, body = c.request("GET", "/summary", token="nope", key=None)
        self.assertEqual(status, 401)
        status, body = self.t1.request("GET", "/summary", key=None)
        self.assertEqual(status, 403)
        status, body = self.feed.request("GET", "/deployments/d1", key=None)
        self.assertEqual(status, 403)

    def test_cross_team_404(self):
        status, _ = self.t2.request("GET", "/deployments/d1", key=None)
        self.assertEqual(status, 404)
        status, _ = self.t1.request("GET", "/deployments/d1", key=None)
        self.assertEqual(status, 200)

    def test_validation_unknown_field(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1}
        status, resp = self.feed.request("POST", "/releases", body)
        self.assertEqual(status, 422)
        self.assertEqual(resp["error"]["code"], "validation_failed")

    def test_validation_bad_version(self):
        for bad in ["1.0", "01.0.0", "1.0.0.0", "1.0.-1", "a.b.c"]:
            body = {"package": "libz", "version": bad, "day": 0}
            status, _ = self.feed.request("POST", "/releases", body)
            self.assertEqual(status, 422, bad)

    def test_stale_time(self):
        status, _ = self.feed.request("POST", "/releases",
                                      {"package": "a", "version": "1.0.0",
                                       "day": 5})
        self.assertEqual(status, 201)
        status, _ = self.feed.request("POST", "/releases",
                                      {"package": "b", "version": "1.0.0",
                                       "day": 4})
        self.assertEqual(status, 409)


class TestTokens(Base):
    def test_rotate_team(self):
        body = {"team_id": "t1", "token": "t1-new", "day": 1}
        status, resp = self.ops.request("POST", "/tokens", body)
        self.assertEqual(status, 200)
        self.assertEqual(resp["token"]["team_id"], "t1")
        self.assertEqual(resp["token"]["day"], 1)
        self.assertNotIn("token", resp["token"])
        status, _ = Client(self.base, "t1-new").request("GET",
                                                        "/deployments/d1",
                                                        key=None)
        self.assertEqual(status, 200)
        status, _ = self.t1.request("GET", "/deployments/d1", key=None)
        self.assertEqual(status, 401)

    def test_token_taken(self):
        body = {"team_id": "t2", "token": "t1-token", "day": 1}
        status, resp = self.ops.request("POST", "/tokens", body)
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "token_taken")

    def test_unknown_team(self):
        body = {"team_id": "zz", "token": "new", "day": 1}
        status, resp = self.ops.request("POST", "/tokens", body)
        self.assertEqual(status, 404)


class TestFeed(Base):
    def test_release_and_dup(self):
        body = {"package": "libz", "version": "1.2.0", "day": 0}
        status, resp = self.feed.request("POST", "/releases", body)
        self.assertEqual(status, 201)
        self.assertEqual(resp["release"],
                         {"ecosystem": "plain", "package": "libz",
                          "version": "1.2.0", "day": 0, "requires": []})
        status, resp = self.feed.request("POST", "/releases",
                                         dict(body, day=1))
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "already_released")

    def test_advisory_and_dup(self):
        body = {"advisory_id": "A1", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 75, "likelihood": 120, "day": 3}
        status, resp = self.feed.request("POST", "/advisories", body)
        self.assertEqual(status, 201)
        adv = resp["advisory"]
        self.assertEqual(adv["published_day"], 3)
        self.assertIsNone(adv["exploited_day"])
        status, resp = self.feed.request("POST", "/advisories", body)
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "already_exists")
        status, resp = self.ops.request("GET", "/advisories/A1", key=None)
        self.assertEqual(status, 200)
        self.assertEqual(resp["advisory"]["advisory_id"], "A1")

    def test_exploited(self):
        body = {"advisory_id": "A1", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 75, "likelihood": 120, "day": 3}
        self.feed.request("POST", "/advisories", body)
        status, resp = self.feed.request(
            "POST", "/advisories/A1/exploited", {"day": 9})
        self.assertEqual(status, 200)
        self.assertEqual(resp["advisory"]["exploited_day"], 9)
        status, resp = self.feed.request(
            "POST", "/advisories/A1/exploited", {"day": 9})
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "already_exploited")


class TestScansExposures(Base):
    def _setup(self):
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "1.0.0", "day": 0})
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "1.2.0", "day": 0})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A1", "package": "libz",
                           "ranges": [{"introduced": "1.0.0",
                                       "fixed": "1.2.0"}],
                           "severity": 95, "likelihood": 10, "day": 0})

    def test_scan_and_exposure(self):
        self._setup()
        status, resp = self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.assertEqual(status, 200)
        self.assertEqual(resp["deployment"]["last_scan_day"], 4)
        status, resp = self.t1.request("GET", "/exposures", key=None)
        self.assertEqual(status, 200)
        exps = resp["exposures"]
        self.assertEqual(len(exps), 1)
        self.assertEqual(exps[0]["opened_day"], 4)
        self.assertEqual(exps[0]["fix_by"], 11)
        self.assertFalse(exps[0]["overdue"])
        self.assertFalse(exps[0]["exploited"])

    def test_scan_replace_closes(self):
        self._setup()
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 5, "packages": [{"package": "libz", "version": "1.2.0"}]})
        status, resp = self.t1.request("GET", "/exposures", key=None)
        self.assertEqual(resp["exposures"], [])

    def test_scan_duplicate_package(self):
        self._setup()
        status, _ = self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 1, "packages": [
                {"package": "libz", "version": "1.0.0"},
                {"package": "libz", "version": "1.2.0"}]})
        self.assertEqual(status, 422)

    def test_scan_unknown_release(self):
        status, resp = self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 1, "packages": [{"package": "libz", "version": "9.9.9"}]})
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "unknown_release")

    def test_exploited_and_overdue(self):
        self._setup()
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.feed.request("POST", "/advisories/A1/exploited", {"day": 5})
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]})
        status, resp = self.t1.request("GET", "/exposures", key=None)
        exp = resp["exposures"][0]
        self.assertTrue(exp["exploited"])
        self.assertFalse(exp["overdue"])
        status, resp = self.ops.request("GET", "/summary", key=None)
        self.assertEqual(resp["day"], 5)

    def test_exposures_filters(self):
        self._setup()
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]})
        status, resp = self.t1.request(
            "GET", "/exposures?limit=0", key=None)
        self.assertEqual(status, 422)
        status, resp = self.t1.request(
            "GET", "/exposures?after=bad", key=None)
        self.assertEqual(status, 422)
        status, resp = self.t2.request(
            "GET", "/exposures?deployment_id=d1", key=None)
        self.assertEqual(status, 404)
        status, resp = self.t1.request(
            "GET", "/exposures?limit=1", key=None)
        self.assertEqual(status, 200)
        self.assertFalse(resp["has_more"])


class TestChangesPlans(Base):
    def test_change_windows(self):
        status, resp = self.ops.request(
            "POST", "/deployments/d1/changes",
            {"day": 20, "criticality": 5, "windows": [1, 4]})
        self.assertEqual(status, 200)
        self.assertEqual(resp["deployment"]["criticality"], 5)
        self.assertEqual(resp["deployment"]["windows"], [1, 4])
        status, resp = self.ops.request("GET", "/deployments/d1", key=None)
        self.assertEqual(resp["deployment"]["criticality"], 5)

    def test_change_requires_field(self):
        status, _ = self.ops.request("POST", "/deployments/d1/changes",
                                     {"day": 2})
        self.assertEqual(status, 422)

    def test_plan_already_planned(self):
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 3, "slots": 2})
        self.assertEqual(status, 201)
        self.assertEqual(resp["plan"]["day"], 3)
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 3, "slots": 2})
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "already_planned")

    def test_plan_aggregates_advisories(self):
        # Two advisories on one package: reference picks only the oldest
        # closing version for the highest-weight advisory; our policy picks a
        # version that closes both.
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "1.0.0", "day": 0})
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "1.5.0", "day": 0})
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "2.0.0", "day": 0})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A1", "package": "libz",
                           "ranges": [{"introduced": "1.0.0",
                                       "fixed": "2.0.0"}],
                           "severity": 10, "likelihood": 1, "day": 0})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A2", "package": "libz",
                           "ranges": [{"introduced": "1.0.0",
                                       "fixed": "1.5.0"}],
                           "severity": 100, "likelihood": 1, "day": 0})
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 0, "slots": 2})
        self.assertEqual(status, 201)
        ups = resp["plan"]["upgrades"]
        self.assertEqual(len(ups), 1)
        self.assertEqual(ups[0]["version"], "2.0.0")
        # Carrying out the upgrade and rescanning closes both exposures.
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 0, "packages": [{"package": "libz", "version": "2.0.0"}]})
        status, resp = self.t1.request("GET", "/exposures", key=None)
        self.assertEqual(resp["exposures"], [])


class TestIdempotencyPersistence(Base):
    def test_replay(self):
        body = {"package": "libz", "version": "1.0.0", "day": 2}
        status, resp = self.feed.request("POST", "/releases", body,
                                         key="same")
        self.assertEqual(status, 201)
        status2, resp2 = self.feed.request("POST", "/releases", body,
                                           key="same")
        self.assertEqual(status2, 201)
        self.assertEqual(resp, resp2)
        status, resp = self.ops.request("GET", "/summary", key=None)
        self.assertEqual(resp["day"], 2)

    def test_conflict(self):
        body = {"package": "libz", "version": "1.0.0", "day": 2}
        self.feed.request("POST", "/releases", body, key="same")
        body2 = {"package": "libz2", "version": "1.0.0", "day": 2}
        status, resp = self.feed.request("POST", "/releases", body2,
                                         key="same")
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "idempotency_key_reuse")

    def test_missing_key(self):
        status, resp = self.feed.request(
            "POST", "/releases",
            {"package": "libz", "version": "1.0.0", "day": 2}, key=None)
        self.assertEqual(status, 422)

    def test_replay_after_restart(self):
        body = {"package": "libz", "version": "1.0.0", "day": 2}
        self.feed.request("POST", "/releases", body, key="r")
        self.restart()
        status, resp = self.feed.request("POST", "/releases", body, key="r")
        self.assertEqual(status, 201)
        status, resp = self.ops.request("GET", "/summary", key=None)
        self.assertEqual(resp["day"], 2)

    def test_state_survives_restart(self):
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "1.0.0", "day": 2})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A1", "package": "libz",
                           "ranges": [{"introduced": "1.0.0", "fixed": None}],
                           "severity": 50, "likelihood": 1, "day": 3})
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.restart()
        status, resp = self.t1.request("GET", "/exposures", key=None)
        self.assertEqual(len(resp["exposures"]), 1)
        status, resp = self.ops.request("GET", "/summary", key=None)
        self.assertEqual(resp["day"], 4)
        self.assertEqual(resp["open_exposures"], 1)

    def test_export_import(self):
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "1.0.0", "day": 2})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A1", "package": "libz",
                           "ranges": [{"introduced": "1.0.0", "fixed": None}],
                           "severity": 50, "likelihood": 1, "day": 3})
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]})
        status, doc = Client(self.base).request("GET", "/_test/export",
                                                token=None, key=None)
        self.assertEqual(status, 200)
        self.reset()
        status, _ = Client(self.base).request("POST", "/_test/import", doc,
                                               token=None)
        self.assertEqual(status, 204)
        status, resp = self.t1.request("GET", "/exposures", key=None)
        self.assertEqual(len(resp["exposures"]), 1)
        # foreign document rejected without change
        status, _ = Client(self.base).request("POST", "/_test/import",
                                               {"nope": 1}, token=None)
        self.assertEqual(status, 422)


class TestMoreRules(Base):
    def test_risk_formula(self):
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "1.0.0", "day": 0})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A1", "package": "libz",
                           "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                           "severity": 75, "likelihood": 1, "day": 0})
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
        # d1 criticality 3, severity 75 => 225
        status, s = self.ops.request("GET", "/summary", key=None)
        self.assertEqual(s["risk"], 225)
        self.assertEqual(s["open_exposures"], 1)
        # Exploit -> x10
        self.feed.request("POST", "/advisories/A1/exploited", {"day": 1})
        status, s = self.ops.request("GET", "/summary", key=None)
        self.assertEqual(s["risk"], 2250)
        self.assertEqual(s["exploited_open"], 1)
        # fix_by for severity 75 is 0+30=30; day 31 overdue -> x5
        self.feed.request("POST", "/releases",
                          {"package": "noop", "version": "1.0.0", "day": 31})
        status, s = self.ops.request("GET", "/summary", key=None)
        self.assertEqual(s["risk"], 2250 * 5)
        self.assertEqual(s["overdue"], 1)

    def test_plan_windows_and_slots(self):
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "1.0.0", "day": 0})
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "2.0.0", "day": 0})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A1", "package": "libz",
                           "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                           "severity": 75, "likelihood": 1, "day": 0})
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})
        # day 1 is not in d1 windows [0,3]
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 1, "slots": 5})
        self.assertEqual(status, 201)
        self.assertEqual(resp["plan"]["upgrades"], [])
        # day 3 is in windows
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 3, "slots": 5})
        self.assertEqual(len(resp["plan"]["upgrades"]), 1)

    def test_exposure_reopen_new_record(self):
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "1.0.0", "day": 0})
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "2.0.0", "day": 0})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A1", "package": "libz",
                           "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                           "severity": 50, "likelihood": 1, "day": 0})
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 2, "packages": [{"package": "libz", "version": "2.0.0"}]})
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]})
        status, resp = self.t1.request("GET", "/exposures", key=None)
        exps = resp["exposures"]
        self.assertEqual(len(exps), 1)
        self.assertEqual(exps[0]["opened_day"], 3)
        self.assertEqual(exps[0]["fix_by"], 3 + 90)

    def test_reset_invalid_changes_nothing(self):
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "1.0.0", "day": 2})
        bad = {"teams": [{"team_id": "a", "token": "x"}],
               "deployments": [],
               "feed_token": "x", "scanner_token": "s", "ops_token": "o"}
        status, _ = Client(self.base).request("POST", "/_test/reset", bad,
                                              token=None)
        self.assertEqual(status, 422)
        status, resp = self.ops.request("GET", "/summary", key=None)
        self.assertEqual(resp["day"], 2)

    def test_idempotency_scoped_across_token_rotation(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        status, _ = self.feed.request("POST", "/releases", body, key="rot")
        self.assertEqual(status, 201)
        status, _ = self.ops.request(
            "POST", "/tokens",
            {"role": "feed", "token": "feed-2", "day": 0})
        self.assertEqual(status, 200)
        newfeed = Client(self.base, "feed-2")
        status, resp = newfeed.request("POST", "/releases", body, key="rot")
        self.assertEqual(status, 201)
        self.assertEqual(resp["release"]["version"], "1.0.0")
        # old token is now unknown
        status, _ = self.feed.request("POST", "/releases",
                                      {"package": "b", "version": "1.0.0",
                                       "day": 0}, key="other")
        self.assertEqual(status, 401)

    def test_idempotency_refusal_replay(self):
        status, _ = self.feed.request("POST", "/releases",
                                      {"package": "libz", "version": "1.0.0",
                                       "day": 5}, key="k")
        self.assertEqual(status, 201)
        body = {"package": "b", "version": "1.0.0", "day": 3}
        status, _ = self.feed.request("POST", "/releases", body, key="stale")
        self.assertEqual(status, 409)
        # Raise the day, replay the recorded refusal with the same key/body.
        self.feed.request("POST", "/releases",
                          {"package": "c", "version": "1.0.0", "day": 6},
                          key="raise")
        status, resp = self.feed.request("POST", "/releases", body,
                                         key="stale")
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "stale_time")


class TestConcurrency(Base):
    def test_listen_backlog_raised(self):
        self.assertGreaterEqual(self.httpd.request_queue_size, 128)

    def test_concurrent_scans_all_succeed(self):
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "1.0.0", "day": 0})
        self.feed.request("POST", "/releases",
                          {"package": "libz", "version": "2.0.0", "day": 0})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A1", "package": "libz",
                           "ranges": [{"introduced": "1.0.0",
                                       "fixed": "2.0.0"}],
                           "severity": 50, "likelihood": 10, "day": 0})
        n = 50
        barrier = threading.Barrier(n + 1)
        results = []
        lock = threading.Lock()

        def worker(i):
            c = Client(self.base, "scanner-token")
            barrier.wait()
            try:
                status, _ = c.request(
                    "POST", "/deployments/d1/scans",
                    {"day": 10, "packages": [
                        {"package": "libz",
                         "version": "1.0.0" if i % 2 == 0 else "2.0.0"}]},
                    key="conc-%d" % i)
            except Exception as e:  # connection reset would surface here
                status = repr(e)
            with lock:
                results.append(status)

        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(n)]
        for t in threads:
            t.start()
        barrier.wait()
        for t in threads:
            t.join()
        self.assertEqual(results, [200] * n)


def _all_days(deployment_id, team_id="t1", criticality=3):
    return {"deployment_id": deployment_id, "team_id": team_id,
            "criticality": criticality, "windows": [0, 1, 2, 3, 4, 5, 6]}


class TestVersions(unittest.TestCase):
    def _increasing(self, eco, seq):
        for a, b in zip(seq, seq[1:]):
            self.assertLess(server.cmp_version(eco, a, b), 0, (eco, a, b))

    def _equal(self, eco, a, b):
        self.assertTrue(server.version_eq(eco, a, b), (eco, a, b))

    def test_plain_order(self):
        self._increasing("plain", ["1.0.0", "1.9.0", "1.10.0", "2.0.0"])

    def test_wren_order(self):
        self._increasing("wren", ["1.0.0-alpha", "1.0.0-alpha.beta",
                                  "1.0.0-beta", "1.0.0-rc", "1.0.0-rc.1"])
        # Spec: a numeric identifier is newer than an alphanumeric one.
        self.assertGreater(server.cmp_version("wren", "1.0.0-1",
                                              "1.0.0-rc"), 0)
        self.assertGreater(server.cmp_version("wren", "1.0.0",
                                              "1.0.0-1"), 0)
        self._equal("wren", "1.4.0+exp.7", "1.4.0")
        self._equal("wren", "1.4.0-rc.2+exp.7", "1.4.0-rc.2")

    def test_heron_order(self):
        self._increasing("heron", ["1.0.dev0", "1.0a1", "1.0b1", "1.0rc1",
                                   "1.0", "1.0.post1", "1.0.1", "1.1", "2.0",
                                   "1!0.1"])
        self._equal("heron", "2.0", "2.0.0")
        self._equal("heron", "2.0", "2.0.0.0.0")

    def test_crane_order(self):
        self._increasing("crane", ["1.0~rc1-1", "1.0", "1.0-1", "1.0-2",
                                   "1.0-10", "1.0a-1", "1.0+dfsg.1", "1.1",
                                   "1.10", "2:0.1", "2:1.0"])
        self._equal("crane", "1.2", "1.2-0")

    def test_invalid_versions(self):
        cases = [("plain", "1.0"), ("plain", "01.0.0"),
                 ("wren", "1.0.0-01"), ("heron", "1.0zzz"),
                 ("heron", "1.2.3.4.5.6"), ("crane", "a1.0"),
                 ("crane", "1.0-"), ("crane", "1.0-1-2")]
        for eco, bad in cases:
            with self.assertRaises(server.ApiError):
                server.parse_version(eco, bad)


class TestEcosystems(Base):
    def _two(self):
        self.reset_deployments([_all_days("d1")])
        self.feed.request("POST", "/releases",
                          {"ecosystem": "heron", "package": "libz",
                           "version": "1.0", "day": 0})
        self.feed.request("POST", "/releases",
                          {"ecosystem": "heron", "package": "libz",
                           "version": "2.0", "day": 0})
        self.feed.request("POST", "/releases",
                          {"ecosystem": "wren", "package": "libz",
                           "version": "1.0.0", "day": 0})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A1", "ecosystem": "heron",
                           "package": "libz",
                           "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                           "severity": 95, "likelihood": 1, "day": 0})
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 0, "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "libz", "version": "1.0"}]})

    def test_package_identity_and_order(self):
        self._two()
        status, resp = self.t1.request("GET", "/deployments/d1", key=None)
        self.assertEqual(status, 200)
        pkgs = resp["deployment"]["packages"]
        self.assertEqual([(p["ecosystem"], p["package"]) for p in pkgs],
                         [("heron", "libz"), ("wren", "libz")])
        status, resp = self.t1.request("GET", "/exposures", key=None)
        self.assertEqual(len(resp["exposures"]), 1)
        self.assertEqual(resp["exposures"][0]["ecosystem"], "heron")

    def test_exposures_ecosystem_filter(self):
        self._two()
        status, resp = self.t1.request("GET", "/exposures?ecosystem=heron",
                                       key=None)
        self.assertEqual(len(resp["exposures"]), 1)
        status, resp = self.t1.request("GET", "/exposures?ecosystem=wren",
                                       key=None)
        self.assertEqual(resp["exposures"], [])
        status, resp = self.t1.request("GET", "/exposures?ecosystem=nix",
                                       key=None)
        self.assertEqual(status, 422)

    def test_same_name_two_ecosystems_scan_ok(self):
        self._two()
        # two entries with the same name but different ecosystems are distinct.
        status, _ = self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 0, "packages": [
                {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                {"ecosystem": "wren", "package": "libz",
                 "version": "1.0.0"}]})
        self.assertEqual(status, 200)
        status, _ = self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 0, "packages": [
                {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                {"ecosystem": "heron", "package": "libz", "version": "2.0"}]})
        self.assertEqual(status, 422)

    def test_invalid_ecosystem(self):
        status, _ = self.feed.request(
            "POST", "/releases",
            {"ecosystem": "nix", "package": "libz", "version": "1.0.0",
             "day": 0})
        self.assertEqual(status, 422)

    def test_version_syntax_per_ecosystem(self):
        status, _ = self.feed.request(
            "POST", "/releases",
            {"ecosystem": "plain", "package": "a", "version": "1.0",
             "day": 0})
        self.assertEqual(status, 422)
        status, _ = self.feed.request(
            "POST", "/releases",
            {"ecosystem": "crane", "package": "a", "version": "1.0.0",
             "day": 0})
        self.assertEqual(status, 201)


class TestYanks(Base):
    def _setup(self):
        self.reset_deployments([_all_days("d1")])
        self.feed.request("POST", "/releases",
                          {"ecosystem": "heron", "package": "libz",
                           "version": "1.0", "day": 0})
        self.feed.request("POST", "/releases",
                          {"ecosystem": "heron", "package": "libz",
                           "version": "2.0", "day": 0})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A1", "ecosystem": "heron",
                           "package": "libz",
                           "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                           "severity": 95, "likelihood": 1, "day": 0})
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 0, "packages": [
                {"ecosystem": "heron", "package": "libz", "version": "1.0"}]})

    def test_yank_names_release_as_released(self):
        self._setup()
        status, resp = self.feed.request(
            "POST", "/yanks",
            {"ecosystem": "heron", "package": "libz", "version": "2.0.0",
             "day": 0})
        self.assertEqual(status, 200)
        self.assertEqual(resp["yank"]["version"], "2.0")
        self.assertEqual(resp["yank"]["ecosystem"], "heron")
        status, resp = self.feed.request(
            "POST", "/yanks",
            {"ecosystem": "heron", "package": "libz", "version": "2.0",
             "day": 0})
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "already_yanked")

    def test_yank_unknown_release(self):
        self._setup()
        status, resp = self.feed.request(
            "POST", "/yanks",
            {"ecosystem": "heron", "package": "libz", "version": "9.0",
             "day": 0})
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "unknown_release")

    def test_yanked_excluded_from_plans(self):
        self._setup()
        self.feed.request(
            "POST", "/yanks",
            {"ecosystem": "heron", "package": "libz", "version": "2.0",
             "day": 0})
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 0, "slots": 5})
        self.assertEqual(status, 201)
        self.assertEqual(resp["plan"]["upgrades"], [])

    def test_scan_may_still_report_yanked(self):
        self._setup()
        self.feed.request(
            "POST", "/yanks",
            {"ecosystem": "heron", "package": "libz", "version": "2.0",
             "day": 0})
        status, _ = self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 0, "packages": [
                {"ecosystem": "heron", "package": "libz", "version": "2.0"}]})
        self.assertEqual(status, 200)

    def test_yank_idempotency_and_roles(self):
        self._setup()
        status, _ = self.feed.request(
            "POST", "/yanks",
            {"ecosystem": "heron", "package": "libz", "version": "2.0",
             "day": 0}, key=None)
        self.assertEqual(status, 422)
        status, _ = self.ops.request(
            "POST", "/yanks",
            {"ecosystem": "heron", "package": "libz", "version": "2.0",
             "day": 0})
        self.assertEqual(status, 403)


class TestFreezes(Base):
    def _setup(self):
        self.reset_deployments([_all_days("d1"), _all_days("d2")])
        self.feed.request("POST", "/releases",
                          {"ecosystem": "heron", "package": "libz",
                           "version": "1.0", "day": 0})
        self.feed.request("POST", "/releases",
                          {"ecosystem": "heron", "package": "libz",
                           "version": "2.0", "day": 0})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A1", "ecosystem": "heron",
                           "package": "libz",
                           "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                           "severity": 95, "likelihood": 1, "day": 0})
        for d in ("d1", "d2"):
            self.scanner.request(
                "POST", "/deployments/%s/scans" % d,
                {"day": 1, "packages": [
                    {"ecosystem": "heron", "package": "libz",
                     "version": "1.0"}]})

    def test_freeze_blocks_upgrade_on_covered_days(self):
        self._setup()
        status, resp = self.t1.request(
            "POST", "/freezes",
            {"deployment_id": "d1", "from": 2, "until": 3, "day": 2})
        self.assertEqual(status, 201)
        self.assertEqual(resp["freeze"],
                         {"deployment_id": "d1", "from": 2, "until": 3,
                          "day": 2})
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 2, "slots": 5})
        deps = [u["deployment_id"] for u in resp["plan"]["upgrades"]]
        self.assertEqual(deps, ["d2"])
        # Outside the freeze window the deployment may be upgraded again.
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 4, "slots": 5})
        deps = sorted(u["deployment_id"] for u in resp["plan"]["upgrades"])
        self.assertEqual(deps, ["d1", "d2"])

    def test_freeze_scoping(self):
        self._setup()
        status, _ = self.t2.request(
            "POST", "/freezes",
            {"deployment_id": "d1", "from": 2, "until": 3, "day": 2})
        self.assertEqual(status, 404)
        status, _ = self.ops.request(
            "POST", "/freezes",
            {"deployment_id": "zz", "from": 2, "until": 3, "day": 2})
        self.assertEqual(status, 404)

    def test_freeze_validation(self):
        self._setup()
        status, _ = self.t1.request(
            "POST", "/freezes",
            {"deployment_id": "d1", "from": 1, "until": 3, "day": 2})
        self.assertEqual(status, 422)
        status, _ = self.t1.request(
            "POST", "/freezes",
            {"deployment_id": "d1", "from": 3, "until": 2, "day": 2})
        self.assertEqual(status, 422)
        status, _ = self.t1.request(
            "POST", "/freezes",
            {"deployment_id": "d1", "from": 2, "until": 3, "day": 2},
            key=None)
        self.assertEqual(status, 422)


class TestPlanSlots(Base):
    def test_shared_slot_for_ecosystem_version(self):
        self.reset_deployments([_all_days("d1"), _all_days("d2")])
        for v in ("1.0", "2.0"):
            self.feed.request("POST", "/releases",
                              {"ecosystem": "heron", "package": "libz",
                               "version": v, "day": 0})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A1", "ecosystem": "heron",
                           "package": "libz",
                           "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                           "severity": 95, "likelihood": 1, "day": 0})
        for d in ("d1", "d2"):
            self.scanner.request(
                "POST", "/deployments/%s/scans" % d,
                {"day": 0, "packages": [
                    {"ecosystem": "heron", "package": "libz",
                     "version": "1.0"}]})
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 0, "slots": 1})
        self.assertEqual(status, 201)
        ups = resp["plan"]["upgrades"]
        self.assertEqual(sorted(u["deployment_id"] for u in ups),
                         ["d1", "d2"])
        self.assertTrue(all(u["version"] == "2.0" for u in ups))

    def test_plain_takes_one_slot_each(self):
        self.reset_deployments([_all_days("d1"), _all_days("d2")])
        for v in ("1.0.0", "2.0.0"):
            self.feed.request("POST", "/releases",
                              {"package": "libz", "version": v, "day": 0})
        self.feed.request("POST", "/advisories",
                          {"advisory_id": "A1", "package": "libz",
                           "ranges": [{"introduced": "1.0.0",
                                       "fixed": "2.0.0"}],
                           "severity": 95, "likelihood": 1, "day": 0})
        for d in ("d1", "d2"):
            self.scanner.request(
                "POST", "/deployments/%s/scans" % d,
                {"day": 0, "packages": [
                    {"package": "libz", "version": "1.0.0"}]})
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 0, "slots": 1})
        self.assertEqual(len(resp["plan"]["upgrades"]), 1)
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 1, "slots": 2})
        self.assertEqual(len(resp["plan"]["upgrades"]), 2)

    def test_different_ecosystems_do_not_share(self):
        self.reset_deployments([_all_days("d1")])
        for eco, v in (("heron", "2.0"), ("wren", "2.0.0")):
            for vv in ({"heron": "1.0", "wren": "1.0.0"}[eco], v):
                self.feed.request("POST", "/releases",
                                  {"ecosystem": eco, "package": "libz",
                                   "version": vv, "day": 0})
        for aid, eco, fixed0 in (("A1", "heron", "2.0"),
                                 ("A2", "wren", "2.0.0")):
            intro = {"heron": "1.0", "wren": "1.0.0"}[eco]
            self.feed.request("POST", "/advisories",
                              {"advisory_id": aid, "ecosystem": eco,
                               "package": "libz",
                               "ranges": [{"introduced": intro,
                                           "fixed": fixed0}],
                               "severity": 95, "likelihood": 1, "day": 0})
        self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 0, "packages": [
                {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                {"ecosystem": "wren", "package": "libz",
                 "version": "1.0.0"}]})
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 0, "slots": 1})
        self.assertEqual(len(resp["plan"]["upgrades"]), 1)


class TestStage1Import(Base):
    def _stage1_doc(self):
        return {
            "format": "exposure-stage1",
            "version": 1,
            "state": {
                "day": 4,
                "teams": {"t1": {}},
                "tokens": {"feed-token": "feed", "scanner-token": "scanner",
                           "ops-token": "ops", "t1-token": "team:t1"},
                "all_tokens": ["feed-token", "ops-token", "scanner-token",
                               "t1-token"],
                "deployments": {
                    "d1": {"team_id": "t1", "criticality": 3,
                           "windows": [0, 3],
                           "packages": [{"package": "libz",
                                         "version": "1.0.0"}],
                           "last_scan_day": 4, "changes": []}},
                "releases": {"libz": [{"version": "1.0.0", "day": 0}]},
                "advisories": {"A1": {
                    "advisory_id": "A1", "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": None}],
                    "severity": 95, "likelihood": 1, "published_day": 0,
                    "exploited_day": None}},
                "exposures": [{
                    "deployment_id": "d1", "advisory_id": "A1",
                    "package": "libz", "version": "1.0.0", "opened_day": 4,
                    "fix_by": 11, "closed_day": None}],
                "plans": {},
                "idem": {"feed": {"old-key": {
                    "path": "POST /releases",
                    "body": json.dumps({"package": "libz",
                                        "version": "1.0.0", "day": 0},
                                       sort_keys=True,
                                       separators=(",", ":")),
                    "status": 201,
                    "response": {"release": {"package": "libz",
                                             "version": "1.0.0",
                                             "day": 0}}}}},
            },
        }

    def test_import_stage1_export(self):
        doc = self._stage1_doc()
        status, _ = Client(self.base).request("POST", "/_test/import", doc,
                                              token=None)
        self.assertEqual(status, 204)
        status, resp = self.t1.request("GET", "/exposures", key=None)
        self.assertEqual(status, 200)
        self.assertEqual(len(resp["exposures"]), 1)
        self.assertEqual(resp["exposures"][0]["ecosystem"], "plain")
        self.assertEqual(resp["exposures"][0]["opened_day"], 4)
        # A response completed before the export is repeated exactly.
        status, resp = self.feed.request(
            "POST", "/releases",
            {"package": "libz", "version": "1.0.0", "day": 0},
            key="old-key")
        self.assertEqual(status, 201)
        self.assertEqual(resp["release"],
                         {"package": "libz", "version": "1.0.0", "day": 0})

    def test_import_foreign_document(self):
        status, _ = Client(self.base).request("POST", "/_test/import",
                                              {"format": "nope"}, token=None)
        self.assertEqual(status, 422)


class TestDashboard(Base):
    def _fetch(self, path):
        req = urllib.request.Request(self.base + path)
        with urllib.request.urlopen(req) as r:
            return r.status, r.headers.get("Content-Type"), r.read().decode()

    def test_dashboard_page(self):
        status, ctype, html = self._fetch("/dashboard")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        for testid in [
                "dashboard-token", "dashboard-open", "dashboard-refresh",
                "dashboard-error", "summary-day", "summary-open-exposures",
                "summary-overdue", "summary-exploited-open", "summary-risk",
                "exposures-ecosystem", "exposures"]:
            self.assertIn('data-testid="%s"' % testid, html, testid)
        for eco in ("plain", "wren", "heron", "crane"):
            self.assertIn('value="%s"' % eco, html)
        self.assertIn('value=""', html)
        # The page loads nothing from another host.
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)


class TestDependencies(Base):
    def test_requires_validation_and_record(self):
        base = {"ecosystem": "wren", "package": "app", "version": "1.0.0",
                "day": 0}
        status, _ = self.feed.request(
            "POST", "/releases",
            dict(base, requires=[{"package": "app",
                                  "range": {"introduced": None,
                                            "fixed": None}}]))
        self.assertEqual(status, 422)
        status, _ = self.feed.request(
            "POST", "/releases",
            dict(base, requires=[
                {"package": "libz", "range": {"introduced": None,
                                              "fixed": None}},
                {"package": "libz", "range": {"introduced": None,
                                              "fixed": None}}]))
        self.assertEqual(status, 422)
        status, resp = self.feed.request(
            "POST", "/releases",
            dict(base, requires=[{"package": "libz",
                                  "range": {"introduced": "1.0.0",
                                            "fixed": "2.0.0"}}]))
        self.assertEqual(status, 201)
        self.assertEqual(resp["release"]["requires"],
                         [{"package": "libz",
                           "range": {"introduced": "1.0.0",
                                     "fixed": "2.0.0"}}])

    def test_exposure_via_top_level(self):
        self.feed.request("POST", "/releases", {
            "ecosystem": "wren", "package": "libz", "version": "1.0.0",
            "day": 0})
        self.feed.request("POST", "/releases", {
            "ecosystem": "wren", "package": "mid", "version": "1.0.0",
            "day": 0, "requires": [{"package": "libz", "range": {
                "introduced": "1.0.0", "fixed": "2.0.0"}}]})
        for name in ("api", "worker"):
            self.feed.request("POST", "/releases", {
                "ecosystem": "wren", "package": name, "version": "1.0.0",
                "day": 0, "requires": [{"package": "mid", "range": {
                    "introduced": "1.0.0", "fixed": "2.0.0"}}]})
        self.feed.request("POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 80, "likelihood": 10, "day": 0})
        self.feed.request("POST", "/advisories", {
            "advisory_id": "A2", "ecosystem": "wren", "package": "mid",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 80, "likelihood": 10, "day": 0})
        self.scanner.request("POST", "/deployments/d1/scans", {
            "day": 0, "packages": [
                {"ecosystem": "wren", "package": "libz",
                 "version": "1.0.0"},
                {"ecosystem": "wren", "package": "mid", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "worker",
                 "version": "1.0.0"}]})
        status, resp = self.ops.request("GET", "/exposures", key=None)
        self.assertEqual(status, 200)
        by = {e["advisory_id"]: e for e in resp["exposures"]}
        self.assertEqual(by["A1"]["via"], ["api", "worker"])
        self.assertEqual(by["A2"]["via"], ["api", "worker"])

    def test_plan_rule3_dependency_example(self):
        self.reset_deployments([
            _all_days("d1")])
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            self.feed.request("POST", "/releases", {
                "package": "libz", "version": v, "day": 0})
        self.feed.request("POST", "/releases", {
            "package": "api", "version": "1.0.0", "day": 0,
            "requires": [{"package": "libz", "range": {
                "introduced": None, "fixed": "1.1.0"}}]})
        self.feed.request("POST", "/releases", {
            "package": "api", "version": "2.0.0", "day": 0,
            "requires": [{"package": "libz", "range": {
                "introduced": "1.1.0", "fixed": None}}]})
        self.feed.request("POST", "/releases", {
            "package": "worker", "version": "1.0.0", "day": 0,
            "requires": [{"package": "libz", "range": {
                "introduced": None, "fixed": "1.1.0"}}]})
        self.feed.request("POST", "/releases", {
            "package": "worker", "version": "2.0.0", "day": 0,
            "requires": [{"package": "libz", "range": {
                "introduced": "1.1.0", "fixed": "2.0.0"}}]})
        self.feed.request("POST", "/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 90, "likelihood": 1, "day": 0})
        self.scanner.request("POST", "/deployments/d1/scans", {
            "day": 0, "packages": [
                {"package": "libz", "version": "1.0.0"},
                {"package": "api", "version": "1.0.0"},
                {"package": "worker", "version": "1.0.0"}]})
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 0, "slots": 2})
        self.assertEqual(status, 201)
        self.assertEqual(resp["plan"]["upgrades"], [])
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 1, "slots": 3})
        self.assertEqual(status, 201)
        ups = {(u["package"], u["version"])
               for u in resp["plan"]["upgrades"]}
        self.assertEqual(ups, {("libz", "1.1.0"), ("api", "2.0.0"),
                               ("worker", "2.0.0")})

    def test_as_of_deployment_and_exposures(self):
        self.feed.request("POST", "/releases", {
            "package": "libz", "version": "1.0.0", "day": 0})
        self.feed.request("POST", "/releases", {
            "package": "libz", "version": "2.0.0", "day": 0})
        self.feed.request("POST", "/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 95, "likelihood": 1, "day": 0})
        self.scanner.request("POST", "/deployments/d1/scans", {
            "day": 0, "packages": [{"package": "libz",
                                    "version": "1.0.0"}]})
        self.scanner.request("POST", "/deployments/d1/scans", {
            "day": 5, "packages": [{"package": "libz",
                                    "version": "2.0.0"}]})
        status, resp = self.t1.request("GET", "/exposures?as_of=2", key=None)
        self.assertEqual(status, 200)
        self.assertEqual(len(resp["exposures"]), 1)
        self.assertEqual(resp["exposures"][0]["version"], "1.0.0")
        status, resp = self.t1.request("GET", "/deployments/d1?as_of=2",
                                       key=None)
        self.assertEqual(resp["deployment"]["last_scan_day"], 0)
        self.assertEqual(resp["deployment"]["packages"][0]["version"],
                         "1.0.0")
        status, resp = self.ops.request("GET", "/summary?as_of=2", key=None)
        self.assertEqual(resp["day"], 2)
        self.assertEqual(resp["open_exposures"], 1)
        for bad in ("-1", "6", "x", ""):
            status, _ = self.ops.request(
                "GET", "/exposures?as_of=" + bad, key=None)
            self.assertEqual(status, 422)


class TestAmendmentsAndLateScans(Base):
    def _setup(self):
        for v in ("1.0.0", "1.5.0", "2.0.0"):
            self.feed.request("POST", "/releases", {
                "package": "libz", "version": v, "day": 0})
        self.feed.request("POST", "/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 80, "likelihood": 1, "day": 0})
        self.scanner.request("POST", "/deployments/d1/scans", {
            "day": 0, "packages": [{"package": "libz",
                                    "version": "1.0.0"}]})

    def test_amendment_changes_ranges_severity_and_fix_by(self):
        self._setup()
        status, resp = self.ops.request("GET", "/exposures", key=None)
        self.assertEqual(resp["exposures"][0]["fix_by"], 0 + 30)
        status, resp = self.feed.request(
            "POST", "/advisories/A1/amendments",
            {"day": 1, "ranges": [{"introduced": "1.0.0",
                                   "fixed": "1.5.0"}], "severity": 95})
        self.assertEqual(status, 200)
        self.assertEqual(resp["advisory"]["amended_day"], 1)
        self.assertEqual(resp["advisory"]["severity"], 95)
        status, resp = self.ops.request("GET", "/advisories/A1", key=None)
        self.assertEqual(resp["advisory"]["ranges"],
                         [{"introduced": "1.0.0", "fixed": "1.5.0"}])
        status, resp = self.ops.request("GET", "/exposures", key=None)
        self.assertEqual(resp["exposures"][0]["fix_by"], 0 + 7)
        # amending after withdrawal is 409 withdrawn
        self.feed.request("POST", "/advisories/A1/withdrawal", {"day": 2})
        status, resp = self.feed.request(
            "POST", "/advisories/A1/amendments", {"day": 3, "severity": 10})
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "withdrawn")
        status, resp = self.feed.request(
            "POST", "/advisories/A1/exploited", {"day": 3})
        self.assertEqual(resp["error"]["code"], "withdrawn")
        status, resp = self.feed.request(
            "POST", "/advisories/A1/withdrawal", {"day": 3})
        self.assertEqual(resp["error"]["code"], "withdrawn")

    def test_withdrawal_closes_as_of_keeps_earlier(self):
        self._setup()
        self.feed.request("POST", "/advisories/A1/withdrawal", {"day": 2})
        status, resp = self.ops.request("GET", "/exposures", key=None)
        self.assertEqual(resp["exposures"], [])
        status, resp = self.ops.request("GET", "/exposures?as_of=1", key=None)
        self.assertEqual(len(resp["exposures"]), 1)
        status, resp = self.ops.request("GET", "/advisories/A1", key=None)
        self.assertEqual(resp["advisory"]["withdrawn_day"], 2)
        self.assertEqual(resp["advisory"]["ranges"],
                         [{"introduced": "1.0.0", "fixed": "2.0.0"}])

    def test_exploited_since_and_before_publication(self):
        self._setup()
        status, resp = self.feed.request(
            "POST", "/advisories/A1/exploited", {"day": 5, "since": 2})
        self.assertEqual(status, 200)
        self.assertEqual(resp["advisory"]["exploited_day"], 2)
        # exploited on as_of 2 (known now)
        status, resp = self.ops.request("GET", "/exposures?as_of=2", key=None)
        self.assertTrue(resp["exposures"][0]["exploited"])
        # not exploited on as_of 1
        status, resp = self.ops.request("GET", "/exposures?as_of=1", key=None)
        self.assertFalse(resp["exposures"][0]["exploited"])
        status, resp = self.feed.request(
            "POST", "/advisories/A1/exploited", {"day": 6})
        self.assertEqual(resp["error"]["code"], "already_exploited")
        # since before publication
        self.feed.request("POST", "/advisories/A1/amendments",
                          {"day": 1, "severity": 50})
        self.feed.request("POST", "/advisories", {
            "advisory_id": "A2", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 50, "likelihood": 1, "day": 5})
        status, resp = self.feed.request(
            "POST", "/advisories/A2/exploited", {"day": 6, "since": 4})
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "before_publication")

    def test_late_scan_and_known(self):
        self.feed.request("POST", "/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 90, "likelihood": 1, "day": 0})
        for v in ("1.0.0", "2.0.0"):
            self.feed.request("POST", "/releases", {
                "package": "libz", "version": v, "day": 0})
        self.scanner.request("POST", "/deployments/d1/scans", {
            "day": 0, "packages": [{"package": "libz",
                                    "version": "2.0.0"}]})
        self.scanner.request("POST", "/deployments/d1/scans", {
            "day": 5, "packages": [{"package": "libz",
                                    "version": "2.0.0"}]})
        # Late scan for day 0 accepted at highest day 5.
        self.scanner.request("POST", "/deployments/d1/scans", {
            "day": 0, "packages": [{"package": "libz",
                                    "version": "1.0.0"}]})
        # As known now, day 0 shows the late 1.0.0 scan.
        status, resp = self.ops.request("GET", "/exposures?as_of=0", key=None)
        self.assertEqual(len(resp["exposures"]), 1)
        self.assertEqual(resp["exposures"][0]["version"], "1.0.0")
        # known=0 cuts before the first request with day > 0 (the day-5 scan
        # accepted before the late scan), so the late scan is excluded.
        status, resp = self.ops.request(
            "GET", "/exposures?as_of=0&known=0", key=None)
        self.assertEqual(resp["exposures"], [])
        status, resp = self.ops.request(
            "GET", "/exposures?as_of=0&known=5", key=None)
        self.assertEqual(len(resp["exposures"]), 1)
        # Raise highest to 20, then a scan at day 5 is more than 14 behind.
        self.scanner.request("POST", "/deployments/d1/scans", {
            "day": 20, "packages": [{"package": "libz",
                                     "version": "2.0.0"}]})
        status, resp = self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 5, "packages": []})
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "stale_time")
        for q in ("as_of=0&known=-1", "as_of=0&known=21", "known=1",
                  "as_of=0&known=x"):
            status, _ = self.ops.request("GET", "/exposures?" + q, key=None)
            self.assertEqual(status, 422, q)


class TestAcceptances(Base):
    def _setup(self):
        self.feed.request("POST", "/releases", {
            "package": "libz", "version": "1.0.0", "day": 0})
        self.feed.request("POST", "/releases", {
            "package": "libz", "version": "2.0.0", "day": 0})
        self.feed.request("POST", "/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 95, "likelihood": 1, "day": 0})
        self.scanner.request("POST", "/deployments/d1/scans", {
            "day": 0, "packages": [{"package": "libz",
                                    "version": "1.0.0"}]})

    def test_acceptance_marks_and_plan_excludes(self):
        self._setup()
        self.scanner.request("POST", "/deployments/d2/scans", {
            "day": 0, "packages": [{"package": "libz",
                                    "version": "1.0.0"}]})
        status, resp = self.t2.request(
            "POST", "/acceptances",
            {"deployment_id": "d2", "advisory_id": "A1",
             "until": 200, "day": 1})
        self.assertEqual(status, 201)
        self.assertEqual(resp["acceptance"],
                         {"deployment_id": "d2", "advisory_id": "A1",
                          "from": 1, "until": 200})
        # as_of before acceptance is not accepted
        status, resp = self.ops.request("GET", "/exposures?as_of=0", key=None)
        by = {e["deployment_id"]: e for e in resp["exposures"]}
        self.assertIsNone(by["d2"]["accepted_until"])
        status, resp = self.ops.request("GET", "/exposures", key=None)
        by = {e["deployment_id"]: e for e in resp["exposures"]}
        self.assertEqual(by["d2"]["accepted_until"], 200)
        self.assertIsNone(by["d1"]["accepted_until"])
        # not overdue or heavy when accepted
        status, before = self.ops.request("GET", "/summary", key=None)
        self.assertEqual(before["open_exposures"], 2)
        self.assertEqual(before["overdue"], 0)
        # advance day past fix_by and check accepted contributes 0 risk
        self.scanner.request("POST", "/deployments/d1/scans", {
            "day": 100, "packages": [{"package": "libz",
                                      "version": "1.0.0"}]})
        status, resp = self.ops.request("GET", "/exposures?as_of=100",
                                        key=None)
        by = {e["deployment_id"]: e for e in resp["exposures"]}
        self.assertFalse(by["d2"]["overdue"])
        self.assertTrue(by["d1"]["overdue"])
        status, summ = self.ops.request("GET", "/summary", key=None)
        # only d1 contributes risk (criticality 3 * 95 * 5 for overdue)
        self.assertEqual(summ["risk"], 3 * 95 * 5)
        self.assertEqual(summ["overdue"], 1)
        # plan for day 101: d2 exposure accepted on plan day is not counted,
        # d1 is the only one upgraded.
        status, resp = self.ops.request("POST", "/plans",
                                        {"day": 101, "slots": 1})
        self.assertEqual(status, 201)
        self.assertEqual(
            [u["deployment_id"] for u in resp["plan"]["upgrades"]], ["d1"])

    def test_acceptance_errors(self):
        self._setup()
        status, resp = self.t2.request(
            "POST", "/acceptances",
            {"deployment_id": "d1", "advisory_id": "A1",
             "until": 2, "day": 0})
        self.assertEqual(status, 404)
        status, resp = self.t1.request(
            "POST", "/acceptances",
            {"deployment_id": "d1", "advisory_id": "A999",
             "until": 2, "day": 0})
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "not_exposed")
        status, resp = self.t1.request(
            "POST", "/acceptances",
            {"deployment_id": "d1", "advisory_id": "A1",
             "until": 2, "day": 3})
        self.assertEqual(status, 422)
        # only accepted on a day within [from, until]
        self.t1.request("POST", "/acceptances",
                        {"deployment_id": "d1", "advisory_id": "A1",
                         "until": 2, "day": 0})
        self.scanner.request("POST", "/deployments/d2/scans", {
            "day": 3, "packages": [{"package": "libz",
                                    "version": "1.0.0"}]})
        status, resp = self.ops.request("GET", "/exposures?as_of=3",
                                        key=None)
        self.assertIsNone(resp["exposures"][0]["accepted_until"])


class TestStage2Import(Base):
    def _stage2_doc(self):
        return {
            "format": "exposure-stage2",
            "version": 2,
            "state": {
                "day": 4,
                "teams": {"t1": {}},
                "tokens": {"feed-token": "feed",
                           "scanner-token": "scanner",
                           "ops-token": "ops", "t1-token": "team:t1"},
                "all_tokens": ["feed-token", "ops-token", "scanner-token",
                               "t1-token"],
                "deployments": {
                    "d1": {"team_id": "t1", "criticality": 3,
                           "windows": [0, 3],
                           "packages": [{"ecosystem": "heron",
                                         "package": "libz",
                                         "version": "1.0"}],
                           "last_scan_day": 4, "changes": []}},
                "releases": {"heron|libz": [
                    {"ecosystem": "heron", "package": "libz",
                     "version": "1.0", "day": 0, "yanked": False}]},
                "advisories": {"A1": {
                    "advisory_id": "A1", "ecosystem": "heron",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0", "fixed": None}],
                    "severity": 95, "likelihood": 1, "published_day": 0,
                    "exploited_day": None}},
                "exposures": [],
                "plans": {},
                "idem": {},
                "freezes": [],
            },
        }

    def test_import_stage2_and_floor(self):
        status, _ = Client(self.base).request(
            "POST", "/_test/import", self._stage2_doc(), token=None)
        self.assertEqual(status, 204)
        status, resp = self.t1.request("GET", "/exposures", key=None)
        self.assertEqual(len(resp["exposures"]), 1)
        self.assertEqual(resp["exposures"][0]["opened_day"], 4)
        status, resp = self.t1.request("GET", "/deployments/d1", key=None)
        self.assertEqual(resp["deployment"]["last_scan_day"], 4)
        # a stage-2 import has no scan floor: a late scan is allowed
        status, _ = self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 3, "packages": [{"ecosystem": "heron",
                                     "package": "libz",
                                     "version": "1.0"}]})
        self.assertEqual(status, 200)
        # as_of / known earlier than the imported highest day are invalid
        status, _ = self.ops.request("GET", "/exposures?as_of=3", key=None)
        self.assertEqual(status, 422)
        status, _ = self.ops.request(
            "GET", "/exposures?as_of=4&known=3", key=None)
        self.assertEqual(status, 422)

    def test_import_stage2_preserves_opened_day(self):
        doc = self._stage2_doc()
        doc["state"]["exposures"] = [{
            "deployment_id": "d1", "advisory_id": "A1",
            "ecosystem": "heron", "package": "libz", "version": "1.0",
            "opened_day": 2, "closed_day": None,
        }]
        status, _ = Client(self.base).request(
            "POST", "/_test/import", doc, token=None)
        self.assertEqual(status, 204)
        status, resp = self.t1.request("GET", "/exposures", key=None)
        self.assertEqual(status, 200)
        self.assertEqual(len(resp["exposures"]), 1)
        self.assertEqual(resp["exposures"][0]["opened_day"], 2)

    def test_import_stage3_scan_floor(self):
        doc = {
            "format": "exposure-stage3",
            "version": 3,
            "state": {
                "day": 4,
                "seq": 5,
                "teams": {"t1": {}},
                "tokens": {"feed-token": "feed",
                           "scanner-token": "scanner",
                           "ops-token": "ops", "t1-token": "team:t1"},
                "all_tokens": ["feed-token", "ops-token", "scanner-token",
                               "t1-token"],
                "deployments": {
                    "d1": {
                        "team_id": "t1", "criticality": 3,
                        "windows": [0, 3], "changes": [],
                        "scans": [{"day": 4, "seq": 5, "packages": [
                            {"ecosystem": "heron", "package": "libz",
                             "version": "1.0"}]}],
                    },
                },
                "releases": {"heron|libz": [{
                    "ecosystem": "heron", "package": "libz",
                    "version": "1.0", "day": 0, "yanked": False,
                    "requires": []}]},
                "advisories": {"A1": {
                    "advisory_id": "A1", "ecosystem": "heron",
                    "package": "libz",
                    "base_ranges": [{"introduced": "1.0", "fixed": None}],
                    "base_severity": 95, "likelihood": 1,
                    "published_day": 0, "published_seq": 1, "events": [],
                    "exploited_day": None, "exploited_seq": 0,
                    "amended_day": None, "withdrawn_day": None}},
                "plans": {},
                "idem": {},
                "freezes": [],
            },
        }
        status, _ = Client(self.base).request(
            "POST", "/_test/import", doc, token=None)
        self.assertEqual(status, 204)
        status, resp = self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 3, "packages": []})
        self.assertEqual(status, 409)
        self.assertEqual(resp["error"]["code"], "stale_time")
        status, _ = self.scanner.request(
            "POST", "/deployments/d1/scans",
            {"day": 4, "packages": [{"ecosystem": "heron",
                                     "package": "libz",
                                     "version": "1.0"}]})
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
