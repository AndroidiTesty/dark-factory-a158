"""Stage-4 rules against `Service.handle`, in process (python -m unittest discover -s tests)."""
from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))

import service as service_module  # noqa: E402
from test_service import FEED, OPS, RESET, SCANNER, Base  # noqa: E402


class Stage4(Base):
    def setUp(self):
        super().setUp()
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.assertEqual(self.post("/releases", FEED, {"package": "libz", "version": v,
                                                           "day": 0})[0], 201)
        self.assertEqual(self.post("/advisories", FEED, {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50,
            "likelihood": 10, "day": 0})[0], 201)
        self.scan("d3", 0, "1.0.0")

    def scan(self, deployment_id, day, version):
        packages = [] if version is None else [{"package": "libz", "version": version}]
        return self.post(f"/deployments/{deployment_id}/scans", SCANNER,
                         {"day": day, "packages": packages})

    def listed(self, query=""):
        s, a = self.call("GET", "/exposures" + query, OPS)
        self.assertEqual(s, 200, a)
        return a["exposures"]

    def advance(self, day):
        """A request that moves the highest accepted day forward."""
        self.post("/releases", FEED, {"package": "libq", "version": f"1.0.{day}", "day": day})

    def test_amendments_and_withdrawal(self):
        self.scan("d1", 2, "1.1.0")
        s, a = self.post("/advisories/A1/amendments", FEED, {
            "day": 3, "ranges": [{"introduced": None, "fixed": "1.2.0"}]})
        self.assertEqual(s, 200)
        self.assertEqual((a["advisory"]["amended_day"], a["advisory"]["withdrawn_day"]), (3, None))
        self.assertEqual([(e["deployment_id"], e["opened_day"]) for e in self.listed()],
                         [("d1", 3), ("d3", 0)])
        self.assertEqual([e["deployment_id"] for e in self.listed("?as_of=2")], ["d3"])
        # a new severity moves fix_by, and as_of reads the severity of that day
        self.post("/advisories/A1/amendments", FEED, {"day": 5, "severity": 95})
        self.assertEqual([e["fix_by"] for e in self.listed()], [3 + 7, 0 + 7])
        self.assertEqual([e["fix_by"] for e in self.listed("?as_of=4")], [3 + 90, 0 + 90])
        self.assertEqual(self.call("GET", "/advisories/A1", OPS)[1]["advisory"]["severity"], 95)
        for bad in ({"day": 5}, {"day": 5, "severity": 101}, {"day": 5, "x": 1},
                    {"day": 5, "ranges": []}, {"day": 5, "ranges": [{"introduced": "1.0",
                                                                     "fixed": None}]}):
            self.assertEqual(self.post("/advisories/A1/amendments", FEED, bad)[0], 422, bad)
        s, a = self.post("/advisories/A1/withdrawal", FEED, {"day": 6})
        self.assertEqual((s, a["advisory"]["withdrawn_day"]), (200, 6))
        self.assertEqual(self.listed(), [])
        self.assertEqual(len(self.listed("?as_of=5")), 2)
        for path, body in (("/advisories/A1/withdrawal", {"day": 6}),
                           ("/advisories/A1/amendments", {"day": 6, "severity": 1}),
                           ("/advisories/A1/exploited", {"day": 6})):
            self.assertEqual(self.post(path, FEED, body)[1]["error"]["code"], "withdrawn")
        self.assertEqual(self.post("/advisories/A9/withdrawal", FEED, {"day": 6})[0], 404)

    def test_publication_record_carries_revision_days(self):
        s, a = self.post("/advisories", FEED, {"advisory_id": "A3", "package": "libz",
                                               "ranges": [{"introduced": None, "fixed": None}],
                                               "severity": 5, "likelihood": 1, "day": 0})
        self.assertEqual((s, a["advisory"]["amended_day"], a["advisory"]["withdrawn_day"]),
                         (201, None, None))
        self.assertEqual(a["advisory"], self.call("GET", "/advisories/A3", OPS)[1]["advisory"])

    def test_since(self):
        self.advance(3)
        self.post("/advisories", FEED, {"advisory_id": "A2", "package": "libz", "day": 3,
                                        "ranges": [{"introduced": None, "fixed": None}],
                                        "severity": 10, "likelihood": 1})
        self.assertEqual(self.post("/advisories/A1/exploited", FEED,
                                   {"day": 5, "since": 6})[0], 422)
        self.assertEqual(self.post("/advisories/A1/exploited", FEED,
                                   {"day": 5, "since": -1})[0], 422)
        self.assertEqual(self.post("/advisories/A2/exploited", FEED,
                                   {"day": 5, "since": 2})[1]["error"]["code"],
                         "before_publication")
        s, a = self.post("/advisories/A1/exploited", FEED, {"day": 5, "since": 2})
        self.assertEqual((s, a["advisory"]["exploited_day"]), (200, 2))
        self.assertTrue(self.listed("?as_of=2&deployment_id=d3")[0]["exploited"])
        self.assertFalse(self.listed("?as_of=1&deployment_id=d3")[0]["exploited"])
        # what was known at the end of day 3: no flag yet
        self.assertFalse(self.listed("?as_of=2&known=3&deployment_id=d3")[0]["exploited"])

    def test_late_scans(self):
        self.advance(20)
        self.assertEqual(self.scan("d1", 6, "1.0.0")[0], 200)
        rows = self.listed("?deployment_id=d1")
        self.assertEqual([(r["opened_day"], r["fix_by"]) for r in rows], [(6, 96)])
        self.assertEqual([e["deployment_id"] for e in self.listed("?as_of=6")], ["d1", "d3"])
        self.assertEqual([e["deployment_id"] for e in self.listed("?as_of=5")], ["d3"])
        self.assertEqual(self.scan("d2", 5, None)[1]["error"]["code"], "stale_time")
        self.assertEqual(self.scan("d2", 6, None)[0], 200)            # exactly 14 back
        # a late scan between two scans changes only the days until the later one
        self.assertEqual(self.scan("d3", 10, "1.1.0")[0], 200)
        self.assertEqual(self.scan("d3", 8, "1.0.0")[0], 200)
        self.assertEqual([e["deployment_id"] for e in self.listed("?as_of=9")], ["d1", "d3"])
        self.assertEqual([e["deployment_id"] for e in self.listed("?as_of=10")], ["d1"])
        dep = self.call("GET", "/deployments/d3", OPS)[1]["deployment"]
        self.assertEqual((dep["last_scan_day"], dep["packages"][0]["version"]), (10, "1.1.0"))
        self.assertEqual(self.call("GET", "/deployments/d3?as_of=9", OPS)[1]["deployment"]
                         ["packages"][0]["version"], "1.0.0")
        # d3 opened day 0, closed by the late scan of day 8? no: day 8 still runs 1.0.0
        self.assertEqual([r["opened_day"] for r in self.listed("?as_of=9&deployment_id=d3")],
                         [0])
        # known: what day 6 looked like at the end of day 6 (before the late scans) vs now
        self.assertEqual([e["deployment_id"] for e in self.listed("?as_of=6&known=6")], ["d3"])
        self.assertEqual(self.call("GET", "/summary?as_of=6&known=6", OPS)[1]["open_exposures"],
                         1)
        self.assertEqual(self.call("GET", "/summary?as_of=6", OPS)[1]["open_exposures"], 2)
        for q in ("known=6", "as_of=6&known=5", "as_of=6&known=21", "as_of=6&known=x",
                  "as_of=6&known="):
            self.assertEqual(self.call("GET", f"/exposures?{q}", OPS)[0], 422, q)
            self.assertEqual(self.call("GET", f"/summary?{q}", OPS)[0], 422, q)
        # the history survives a restart
        before = [self.listed(f"?as_of={d}&known={k}") for d in (0, 6, 9) for k in (9, 20)]
        self.restart()
        self.assertEqual([self.listed(f"?as_of={d}&known={k}") for d in (0, 6, 9)
                          for k in (9, 20)], before)

    def test_acceptances(self):
        body = {"deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": 5}
        self.assertEqual(self.post("/acceptances", "tok-t2", body)[0], 404)
        self.assertEqual(self.post("/acceptances", FEED, body)[0], 403)
        self.assertEqual(self.post("/acceptances", OPS, {**body, "advisory_id": "A9"})[1]
                         ["error"]["code"], "not_exposed")
        self.assertEqual(self.post("/acceptances", OPS, {**body, "deployment_id": "d1"})[1]
                         ["error"]["code"], "not_exposed")
        self.assertEqual(self.post("/acceptances", OPS, {**body, "until": 4})[0], 422)
        s, a = self.post("/acceptances", "tok-t1", body)
        self.assertEqual((s, a), (201, {"acceptance": {"deployment_id": "d3",
                                                       "advisory_id": "A1", "from": 5,
                                                       "until": 20}}))
        self.post("/acceptances", OPS, {**body, "until": 12, "day": 6})
        self.assertEqual(self.listed()[0]["accepted_until"], 20)
        self.assertEqual(self.call("GET", "/summary", OPS)[1]["risk"], 0)
        self.assertEqual(self.call("GET", "/summary?as_of=4", OPS)[1]["risk"], 50)
        self.assertIsNone(self.listed("?as_of=4")[0]["accepted_until"])
        # past fix_by while accepted: not overdue
        self.advance(100)
        self.assertEqual(self.listed()[0]["overdue"], True)
        self.assertEqual(self.listed("?as_of=20")[0]["overdue"], False)
        # plans leave accepted exposures alone, and rule 4 does not count them
        self.post("/acceptances", OPS, {**body, "until": 120, "day": 100})
        self.assertEqual(self.post("/plans", OPS, {"day": 101, "slots": 5})[1]["plan"]
                         ["upgrades"], [])

    def test_stage3_import_floors(self):
        records = [{"k": "reset", "body": RESET},
                   {"k": "idem", "c": "feed", "key": "r1", "p": "/releases",
                    "b": service_module.canonical({"package": "libz", "version": "1.0.0",
                                                   "day": 9}),
                    "s": 201, "r": {"release": {"ecosystem": "plain", "package": "libz",
                                                "version": "1.0.0", "day": 9,
                                                "requires": []}},
                    "e": {"op": "release", "ecosystem": "plain", "package": "libz",
                          "version": "1.0.0", "day": 9, "requires": []}}]
        fmt = "exposure-service/stage-3"
        document = {"format": fmt, "records": records,
                    "signature": service_module.sign(records, fmt)}
        self.assertEqual(self.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(self.scan("d1", 8, "1.0.0")[1]["error"]["code"], "stale_time")
        self.assertEqual(self.scan("d1", 9, "1.0.0")[0], 200)
        self.assertEqual(self.call("GET", "/summary?as_of=3", OPS)[0], 200)
        self.assertEqual(self.call("GET", "/summary?as_of=3&known=8", OPS)[0], 422)
        self.assertEqual(self.call("GET", "/summary?as_of=3&known=9", OPS)[0], 200)
        self.restart()
        self.assertEqual(self.scan("d2", 8, "1.0.0")[1]["error"]["code"], "stale_time")


class StartPolicy4(Stage4):
    policy = "start"


if __name__ == "__main__":
    unittest.main()
