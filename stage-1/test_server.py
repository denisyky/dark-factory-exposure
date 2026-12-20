#!/usr/bin/env python3
"""Tests for the stage-1 Exposure service.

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
                         {"package": "libz", "version": "1.2.0", "day": 0})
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
