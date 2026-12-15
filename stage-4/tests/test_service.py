"""Spec checks against `Service.handle`, in process (python -m unittest discover -s tests)."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from service import Service  # noqa: E402

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
RESET = {
    "teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": list(range(7))},
    ],
    "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
}


class Base(unittest.TestCase):
    policy = "improved"

    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="exposure-test-")
        self.svc = Service(self.folder, self.policy)
        self.keys = 0
        self.assertEqual(self.call("POST", "/_test/reset", body=RESET)[0], 204)

    def tearDown(self):
        self.svc.journal.close()
        shutil.rmtree(self.folder, ignore_errors=True)

    def call(self, method, path, token=None, body=None, key=None, raw=None):
        headers = {}
        if token is not None:
            headers["authorization"] = f"Bearer {token}"
        if key is not None:
            headers["idempotency-key"] = key
        data = raw if raw is not None else (b"" if body is None else json.dumps(body).encode())
        status, answer = self.svc.handle(method, path, headers, data)
        return status, json.loads(json.dumps(answer)) if answer is not None else None

    def post(self, path, token, body, key=None):
        if key is None:
            self.keys += 1
            key = f"k{self.keys}"
        return self.call("POST", path, token, body, key)

    def code(self, answer):
        return answer["error"]["code"]

    def restart(self):
        self.svc.journal.close()
        self.svc = Service(self.folder, self.policy)

    def libz(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.assertEqual(self.post("/releases", FEED,
                                       {"package": "libz", "version": v, "day": 0})[0], 201)
        self.assertEqual(self.post("/advisories", FEED, {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 100, "day": 0})[0], 201)
        self.assertEqual(self.post("/deployments/d1/scans", SCANNER, {
            "day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]})[0], 200)


class Contract(Base):
    def test_health_and_unknown_route(self):
        self.assertEqual(self.call("GET", "/health")[0], 200)
        self.assertEqual(self.call("GET", "/nope", OPS)[0], 404)

    def test_check_order(self):
        # token before everything
        self.assertEqual(self.post("/releases", "bad", {"x": 1})[0], 401)
        self.assertEqual(self.call("POST", "/releases", None, {"x": 1}, "k")[0], 401)
        # permission before path ids and body
        self.assertEqual(self.post("/deployments/zz/scans", FEED, {"x": 1})[0], 403)
        # path ids before body
        self.assertEqual(self.post("/deployments/zz/scans", SCANNER, {"x": 1})[0], 404)
        # body before key and stale
        s, a = self.post("/releases", FEED, {"package": "libz", "version": "01.0.0", "day": 0})
        self.assertEqual((s, self.code(a)), (422, "validation_failed"))

    def test_validation(self):
        bad = [
            {"package": "libz", "version": "1.0", "day": 0},
            {"package": "Libz", "version": "1.0.0", "day": 0},
            {"package": "libz", "version": "1.0.0", "day": -1},
            {"package": "libz", "version": "1.0.0", "day": 1.0},
            {"package": "libz", "version": "1.0.0", "day": True},
            {"package": "libz", "version": "1.0.0"},
            {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1},
            {"package": "libz", "version": "1234567890.0.0", "day": 0},
        ]
        for body in bad:
            self.assertEqual(self.post("/releases", FEED, body)[0], 422, body)
        self.assertEqual(self.call("POST", "/releases", FEED, raw=b"{nope", key="x")[0], 422)
        self.assertEqual(self.call("POST", "/releases", FEED,
                                   {"package": "libz", "version": "1.0.0", "day": 0})[0], 422)
        self.assertEqual(self.post("/releases", FEED,
                                   {"package": "libz", "version": "999999999.0.0", "day": 0})[0],
                         201)

    def test_advisory_rules(self):
        base = {"advisory_id": "A1", "package": "libz", "severity": 50, "likelihood": 5,
                "day": 0, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]}
        for change in ({"ranges": []}, {"ranges": [{"introduced": "1.2.0", "fixed": "1.2.0"}]},
                       {"ranges": [{"introduced": None}]}, {"severity": 101},
                       {"likelihood": 1001}, {"ranges": [{"introduced": None, "fixed": None,
                                                           "x": 1}]}):
            self.assertEqual(self.post("/advisories", FEED, {**base, **change})[0], 422, change)
        s, a = self.post("/advisories", FEED, base)
        self.assertEqual(s, 201)
        self.assertEqual(a["advisory"]["published_day"], 0)
        self.assertIsNone(a["advisory"]["exploited_day"])
        self.assertEqual(self.code(self.post("/advisories", FEED, base)[1]), "already_exists")
        s, a = self.post("/advisories/A1/exploited", FEED, {"day": 2})
        self.assertEqual((s, a["advisory"]["exploited_day"]), (200, 2))
        self.assertEqual(self.code(self.post("/advisories/A1/exploited", FEED, {"day": 2})[1]),
                         "already_exploited")
        self.assertEqual(self.call("GET", "/advisories/A1", OPS)[1]["advisory"]["exploited_day"],
                         2)
        self.assertEqual(self.call("GET", "/advisories/A1", "tok-t1")[0], 403)
        self.assertEqual(self.call("GET", "/advisories/nope", OPS)[0], 404)

    def test_stale_time(self):
        self.assertEqual(self.post("/releases", FEED,
                                   {"package": "libz", "version": "1.0.0", "day": 5})[0], 201)
        s, a = self.post("/releases", FEED, {"package": "libz", "version": "1.1.0", "day": 4})
        self.assertEqual((s, self.code(a)), (409, "stale_time"))
        # refusals do not raise the day
        self.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 9})
        self.assertEqual(self.call("GET", "/summary", OPS)[1]["day"], 5)

    def test_scans_and_deployments(self):
        self.libz()
        s, a = self.post("/deployments/d1/scans", SCANNER, {
            "day": 1, "packages": [{"package": "libz", "version": "1.0.0"},
                                   {"package": "libz", "version": "1.1.0"}]})
        self.assertEqual(s, 422)
        s, a = self.post("/deployments/d1/scans", SCANNER, {
            "day": 1, "packages": [{"package": "libq", "version": "1.0.0"}]})
        self.assertEqual(self.code(a), "unknown_release")
        dep = self.call("GET", "/deployments/d1", "tok-t1")[1]["deployment"]
        self.assertEqual(dep, {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                               "windows": [0], "last_scan_day": 0,
                               "packages": [{"ecosystem": "plain", "package": "libz",
                                             "version": "1.0.0"}]})
        self.assertEqual(self.call("GET", "/deployments/d1", "tok-t2")[0], 404)
        self.assertEqual(self.call("GET", "/deployments/d2", "tok-t2")[1]["deployment"]
                         ["last_scan_day"], None)
        self.assertEqual(self.call("GET", "/deployments/d1", FEED)[0], 403)

    def test_changes(self):
        self.assertEqual(self.post("/deployments/d1/changes", OPS, {"day": 1})[0], 422)
        self.assertEqual(self.post("/deployments/d1/changes", OPS,
                                   {"day": 1, "windows": [1, 1]})[0], 422)
        s, a = self.post("/deployments/d1/changes", OPS, {"day": 1, "windows": [4, 1]})
        self.assertEqual((s, a["deployment"]["windows"], a["deployment"]["criticality"]),
                         (200, [4, 1], 3))

    def test_exposures_lifecycle_and_summary(self):
        self.libz()
        rows = self.call("GET", "/exposures", OPS)[1]
        self.assertEqual(rows["exposures"], [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "version": "1.0.0", "via": ["libz"], "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False,
            "accepted_until": None}])
        # version moves inside the range: same exposure, version updated
        self.post("/deployments/d1/scans", SCANNER,
                  {"day": 3, "packages": [{"package": "libz", "version": "1.1.0"}]})
        row = self.call("GET", "/exposures", OPS)[1]["exposures"][0]
        self.assertEqual((row["version"], row["opened_day"]), ("1.1.0", 0))
        # close and reopen: a new exposure
        self.post("/deployments/d1/scans", SCANNER,
                  {"day": 4, "packages": [{"package": "libz", "version": "1.2.0"}]})
        self.assertEqual(self.call("GET", "/exposures", OPS)[1]["exposures"], [])
        self.post("/deployments/d1/scans", SCANNER,
                  {"day": 31, "packages": [{"package": "libz", "version": "1.0.0"}]})
        row = self.call("GET", "/exposures", OPS)[1]["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"]), (31, 61))
        self.post("/deployments/d1/changes", OPS, {"day": 62, "criticality": 4})
        self.post("/advisories/A1/exploited", FEED, {"day": 62})
        summary = self.call("GET", "/summary", OPS)[1]
        self.assertEqual(summary, {"day": 62, "open_exposures": 1, "overdue": 1,
                                   "exploited_open": 1, "risk": 4 * 75 * 10 * 5})
        self.assertEqual(self.call("GET", "/summary", "tok-t1")[0], 403)

    def test_exposure_publication_opens_and_paging(self):
        for v in ("1.0.0", "2.0.0"):
            self.post("/releases", FEED, {"package": "libz", "version": v, "day": 0})
        for d in ("d1", "d2", "d3"):
            self.post(f"/deployments/{d}/scans", SCANNER,
                      {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]})
        for i in range(3):
            self.post("/advisories", FEED, {
                "advisory_id": f"A{i}", "package": "libz", "severity": 95, "likelihood": 1,
                "ranges": [{"introduced": None, "fixed": "2.0.0"}], "day": 2})
        all_rows = self.call("GET", "/exposures", OPS)[1]["exposures"]
        self.assertEqual(len(all_rows), 9)
        self.assertEqual(all_rows[0]["opened_day"], 2)
        self.assertEqual(all_rows[0]["fix_by"], 9)
        page = self.call("GET", "/exposures?limit=4", OPS)[1]
        self.assertTrue(page["has_more"])
        rest = self.call("GET", "/exposures?limit=500&after=d2/A0", OPS)[1]
        self.assertEqual([(r["deployment_id"], r["advisory_id"]) for r in rest["exposures"]],
                         [("d2", "A1"), ("d2", "A2"), ("d3", "A0"), ("d3", "A1"), ("d3", "A2")])
        self.assertFalse(rest["has_more"])
        team = self.call("GET", "/exposures", "tok-t1")[1]["exposures"]
        self.assertEqual({r["deployment_id"] for r in team}, {"d1", "d3"})
        self.assertEqual(self.call("GET", "/exposures?deployment_id=d2", "tok-t1")[0], 404)
        self.assertEqual(len(self.call("GET", "/exposures?deployment_id=d2", OPS)[1]
                             ["exposures"]), 3)
        for q in ("limit=0", "limit=501", "limit=x", "after=d1", "after=d1/A1/x"):
            self.assertEqual(self.call("GET", f"/exposures?{q}", OPS)[0], 422, q)
        self.assertEqual(self.call("GET", "/exposures", FEED)[0], 403)

    def test_tokens(self):
        s, a = self.post("/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 0})
        self.assertEqual((s, a), (200, {"token": {"role": "feed", "day": 0}}))
        self.assertEqual(self.post("/releases", FEED,
                                   {"package": "libz", "version": "1.0.0", "day": 0})[0], 401)
        self.assertEqual(self.post("/releases", "feed-2",
                                   {"package": "libz", "version": "1.0.0", "day": 0})[0], 201)
        self.assertEqual(self.code(self.post("/tokens", OPS, {"role": "scanner",
                                                              "token": FEED, "day": 0})[1]),
                         "token_taken")
        self.assertEqual(self.post("/tokens", OPS, {"team_id": "t9", "token": "n", "day": 0})[0],
                         404)
        for body in ({"token": "n", "day": 0}, {"role": "ops", "token": "n", "day": 0},
                     {"role": "feed", "team_id": "t1", "token": "n", "day": 0},
                     {"team_id": "t1", "token": "", "day": 0}):
            self.assertEqual(self.post("/tokens", OPS, body)[0], 422, body)
        s, a = self.post("/tokens", OPS, {"team_id": "t1", "token": "t1-new", "day": 1})
        self.assertEqual(a, {"token": {"team_id": "t1", "day": 1}})
        self.assertEqual(self.call("GET", "/deployments/d1", "t1-new")[0], 200)
        self.assertEqual(self.call("GET", "/deployments/d1", "tok-t1")[0], 401)

    def test_idempotency(self):
        body = {"package": "libz", "version": "1.0.0", "day": 3}
        first = self.post("/releases", FEED, body, key="same")
        self.assertEqual(self.post("/releases", FEED, body, key="same"), first)
        self.assertEqual(self.code(self.post("/releases", FEED, {**body, "day": 4},
                                             key="same")[1]), "idempotency_key_reuse")
        self.assertEqual(self.code(self.post("/advisories", FEED, {
            "advisory_id": "A1", "package": "libz", "severity": 1, "likelihood": 1, "day": 3,
            "ranges": [{"introduced": None, "fixed": None}]}, key="same")[1]),
            "idempotency_key_reuse")
        # a refusal is remembered too
        refused = self.post("/releases", FEED, body, key="again")
        self.assertEqual(self.code(refused[1]), "already_released")
        # repeat recognised before stale_time; refusal replayed
        self.post("/releases", FEED, {"package": "libz", "version": "2.0.0", "day": 10})
        self.assertEqual(self.post("/releases", FEED, body, key="same"), first)
        self.assertEqual(self.post("/releases", FEED, body, key="again"), refused)
        # keys are per caller, kept across a new token
        self.assertEqual(self.post("/plans", OPS, {"day": 10, "slots": 0}, key="same")[0], 201)
        self.post("/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 10})
        self.assertEqual(self.post("/releases", "feed-2", body, key="same"), first)
        # missing / bad key
        self.assertEqual(self.call("POST", "/releases", "feed-2", body)[0], 422)
        self.assertEqual(self.call("POST", "/releases", "feed-2", body, key="x" * 201)[0], 422)

    def test_restart_keeps_everything(self):
        self.libz()
        plan = self.post("/plans", OPS, {"day": 0, "slots": 3}, key="p0")
        before = (self.call("GET", "/exposures", OPS), self.call("GET", "/summary", OPS),
                  self.call("GET", "/deployments/d1", OPS))
        self.post("/tokens", OPS, {"role": "scanner", "token": "scan-2", "day": 0})
        self.restart()
        self.assertEqual((self.call("GET", "/exposures", OPS), self.call("GET", "/summary", OPS),
                          self.call("GET", "/deployments/d1", OPS)), before)
        self.assertEqual(self.post("/plans", OPS, {"day": 0, "slots": 3}, key="p0"), plan)
        self.assertEqual(self.code(self.post("/plans", OPS, {"day": 0, "slots": 3})[1]),
                         "already_planned")
        self.assertEqual(self.call("GET", "/deployments/d1", "scan-2")[0], 403)
        self.assertEqual(self.call("GET", "/deployments/d1", SCANNER)[0], 401)

    def test_torn_journal_tail_is_dropped(self):
        self.libz()
        with open(self.svc.journal.path, "ab") as tail:
            tail.write(b'{"k":"idem","c":"feed"')
        self.restart()
        self.assertEqual(len(self.call("GET", "/exposures", OPS)[1]["exposures"]), 1)
        self.assertEqual(self.post("/releases", FEED,
                                   {"package": "libz", "version": "9.0.0", "day": 0})[0], 201)
        self.restart()
        self.assertEqual(self.code(self.post("/releases", FEED, {
            "package": "libz", "version": "9.0.0", "day": 0})[1]), "already_released")

    def test_export_import(self):
        self.libz()
        self.post("/plans", OPS, {"day": 0, "slots": 1}, key="p")
        document = self.call("GET", "/_test/export")[1]
        exposures = self.call("GET", "/exposures", OPS)
        self.assertEqual(self.call("POST", "/_test/reset", body=RESET)[0], 204)
        self.assertEqual(self.call("GET", "/exposures", OPS)[1]["exposures"], [])
        bad = json.loads(json.dumps(document))
        bad["records"][1]["s"] = 500
        self.assertEqual(self.call("POST", "/_test/import", body=bad)[0], 422)
        self.assertEqual(self.call("POST", "/_test/import", body={"teams": []})[0], 422)
        self.assertEqual(self.call("GET", "/exposures", OPS)[1]["exposures"], [])
        self.assertEqual(self.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(self.call("GET", "/exposures", OPS), exposures)
        self.assertEqual(self.code(self.post("/plans", OPS, {"day": 0, "slots": 1})[1]),
                         "already_planned")
        self.restart()
        self.assertEqual(self.call("GET", "/exposures", OPS), exposures)

    def test_reset_validation(self):
        for change in ({"teams": [{"team_id": "t1", "token": FEED}]},
                       {"deployments": [{"deployment_id": "d1", "team_id": "t9",
                                         "criticality": 3, "windows": [0]}]},
                       {"deployments": [{"deployment_id": "d1", "team_id": "t1",
                                         "criticality": 6, "windows": [0]}]},
                       {"deployments": [{"deployment_id": "d1", "team_id": "t1",
                                         "criticality": 3, "windows": []}]},
                       {"ops_token": ""}, {"extra": 1}):
            self.assertEqual(self.call("POST", "/_test/reset", body={**RESET, **change})[0], 422,
                             change)
        self.assertEqual(self.call("GET", "/deployments/d1", OPS)[0], 200)


class GroupCommit(Base):
    def test_concurrent_writes_share_fsyncs_and_answer_only_when_durable(self):
        import threading  # pylint: disable=import-outside-toplevel
        import time  # pylint: disable=import-outside-toplevel
        from unittest import mock  # pylint: disable=import-outside-toplevel
        real, calls = os.fsync, []

        def slow_fsync(fd):
            calls.append(fd)
            time.sleep(0.02)          # a slow disk: 50 serial fsyncs would take 1 s
            real(fd)

        problems, barrier = [], threading.Barrier(50)

        def write(i):
            barrier.wait()
            key = f"g{i}"
            status, _ = self.call("POST", "/releases", FEED,
                                  {"package": "libz", "version": f"1.{i}.0", "day": 0}, key)
            seq = next(n for n, r in enumerate(self.svc.records) if r.get("key") == key)
            if status != 201 or self.svc.journal.durable < seq:
                problems.append((i, status, seq, self.svc.journal.durable))

        with mock.patch("journal.os.fsync", slow_fsync):
            started = time.monotonic()
            threads = [threading.Thread(target=write, args=(i,)) for i in range(50)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            elapsed = time.monotonic() - started
        self.assertEqual(problems, [])
        self.assertLess(len(calls), 50)
        self.assertLess(elapsed, 0.8)
        self.restart()
        self.assertEqual(len(self.svc.state.versions["plain/libz"]), 50)


class Plans(Base):
    def setUp(self):
        super().setUp()
        for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            self.post("/releases", FEED, {"package": "libz", "version": v, "day": 0})
        self.post("/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 0})
        for d in ("d1", "d2", "d3"):
            self.post(f"/deployments/{d}/scans", SCANNER, {"day": 0, "packages": [
                {"package": "libz", "version": "1.0.0"}, {"package": "libq", "version": "1.0.0"}]})
        self.post("/advisories", FEED, {"advisory_id": "A1", "package": "libz", "severity": 80,
                                        "likelihood": 1, "day": 0,
                                        "ranges": [{"introduced": None, "fixed": "1.1.0"}]})
        self.post("/advisories", FEED, {"advisory_id": "A2", "package": "libz", "severity": 50,
                                        "likelihood": 1, "day": 0,
                                        "ranges": [{"introduced": None, "fixed": "1.3.0"}]})
        self.post("/advisories", FEED, {"advisory_id": "A3", "package": "libq", "severity": 50,
                                        "likelihood": 1, "day": 0,
                                        "ranges": [{"introduced": None, "fixed": None}]})

    def check_rules(self, plan, day, slots):
        done = set()
        self.assertLessEqual(len(plan["upgrades"]), slots)
        for u in plan["upgrades"]:
            dep = self.call("GET", f"/deployments/{u['deployment_id']}", OPS)[1]["deployment"]
            self.assertIn(day % 7, dep["windows"])
            running = {p["package"]: p["version"] for p in dep["packages"]}
            self.assertIn(u["package"], running)
            self.assertGreater(tuple(map(int, u["version"].split("."))),
                               tuple(map(int, running[u["package"]].split("."))))
            self.assertNotIn((u["deployment_id"], u["package"]), done)
            done.add((u["deployment_id"], u["package"]))

    def test_rules_3_and_4(self):
        s, a = self.post("/plans", OPS, {"day": 0, "slots": 10})
        self.assertEqual(s, 201)
        plan = a["plan"]
        self.assertEqual((plan["day"], plan["slots"]), (0, 10))
        self.check_rules(plan, 0, 10)
        # every windowed deployment's libz can be fixed; libq cannot (no fixed version)
        self.assertEqual(sorted(u["deployment_id"] for u in plan["upgrades"]),
                         ["d1", "d2", "d3"])
        if self.policy == "improved":
            self.assertTrue(all(u["version"] == "1.3.0" for u in plan["upgrades"]))
        s, a = self.post("/plans", OPS, {"day": 1, "slots": 1})
        self.assertEqual([u["deployment_id"] for u in a["plan"]["upgrades"]], ["d3"])
        self.assertEqual(self.post("/plans", OPS, {"day": 1, "slots": 1})[0], 409)
        self.assertEqual(self.post("/plans", OPS, {"day": 2, "slots": 1001})[0], 422)
        self.assertEqual(self.post("/plans", OPS, {"day": 2, "slots": 0})[1]["plan"]["upgrades"],
                         [])


class StartPolicy(Plans):
    policy = "start"

    def test_start_takes_oldest_closing_version_by_weight(self):
        plan = self.post("/plans", OPS, {"day": 0, "slots": 10})[1]["plan"]
        # A1 (sev 80) ranks first on every deployment; oldest outside A1 is 1.1.0
        self.assertEqual(plan["upgrades"], [
            {"deployment_id": d, "ecosystem": "plain", "package": "libz", "version": "1.1.0"}
            for d in ("d2", "d1", "d3")])


if __name__ == "__main__":
    unittest.main()
