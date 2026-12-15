"""Stage-2 rules against `Service.handle`, in process (python -m unittest discover -s tests)."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))

from rules import order  # noqa: E402
from test_service import FEED, OPS, RESET, SCANNER, Base  # noqa: E402

import service as service_module  # noqa: E402


def older(ecosystem, a, b):
    return order(ecosystem, a) < order(ecosystem, b)


class Versions(unittest.TestCase):
    def test_grammar(self):
        good = {"plain": ["0.0.0", "1.10.0", "999999999.0.1"],
                "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7",
                         "1.0.0-0", "1.0.0-x-y.01a", "1.0.0+001"],
                "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0",
                          "1.2.3.4.5", "0!0"],
                "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "007", "1.0-0~a",
                          "1a"]}
        bad = {"plain": ["1.0", "01.0.0", "1.0.0-rc", "1234567890.0.0", ""],
               "wren": ["1.0", "1.0.0-", "1.0.0-01", "1.0.0-rc..1", "1.0.0+", "01.0.0",
                        "1.0.0-a_b"],
                "heron": ["1.2.3.4.5.6", "2.0rc", "2.0-rc1", "01.0", "1!", "2.0.post",
                          "2.0rc1.post1", "a1.0", "1.0a01"],
                "crane": ["a1", "1.0-", "1-2-3", "1:a", "01:1.0", "1.2_3", "1234567890",
                          "1.0-x" + "1" * 10, "-1"]}
        for ecosystem, texts in good.items():
            for text in texts:
                self.assertIsNotNone(order(ecosystem, text), (ecosystem, text))
        for ecosystem, texts in bad.items():
            for text in texts:
                self.assertIsNone(order(ecosystem, text), (ecosystem, text))
        self.assertIsNone(order("crane", "1." + "0" * 63))       # 65 characters
        self.assertIsNotNone(order("crane", "1." + "0" * 8 + ".0" * 27))
        self.assertIsNone(order("pip", "1.0.0"))

    def test_orders(self):
        chains = {
            "plain": ["1.9.0", "1.10.0", "2.0.0"],
            "wren": ["1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-beta",
                     "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0-1", "1.0.0",
                     "1.0.1"],
            "heron": ["1.0.dev0", "1.0a1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0.post1",
                      "1.0.1", "1.1", "9.9", "1!0.1"],
            "crane": ["1.0~rc1-1", "1.0-1", "1.0-1+b", "1.0a-1", "1.0.1-1", "1.0+dfsg-1",
                      "1.2-1", "1.10-1", "1:0.1"],
        }
        for ecosystem, chain in chains.items():
            for a, b in zip(chain, chain[1:]):
                self.assertTrue(older(ecosystem, a, b), (ecosystem, a, b))
        # numeric identifiers are newer than alphanumeric ones in wren pre-releases
        self.assertTrue(older("wren", "1.0.0-rc", "1.0.0-1"))
        same = [("wren", "1.0.0+a", "1.0.0+b"), ("wren", "1.0.0-rc.1+x", "1.0.0-rc.1"),
                ("heron", "2.0", "2.0.0"), ("heron", "0!2.0", "2"), ("heron", "1.0a1", "1.0.0a1"),
                ("crane", "1.0", "0:1.0-0"), ("crane", "1.01", "1.1"), ("crane", "1.0-00", "1.0")]
        for ecosystem, a, b in same:
            self.assertEqual(order(ecosystem, a), order(ecosystem, b), (ecosystem, a, b))
        # crane: `~` < end of run < letters < `.` < `+`
        self.assertTrue(older("crane", "1~", "1"))
        self.assertTrue(older("crane", "1", "1a"))
        self.assertTrue(older("crane", "1a", "1."))
        self.assertTrue(older("crane", "1.", "1+"))
        self.assertTrue(older("crane", "1.0", "1.0.0"))


class Api(Base):
    def rel(self, ecosystem, package, *versions, day=0):
        for v in versions:
            s, a = self.post("/releases", FEED, {"ecosystem": ecosystem, "package": package,
                                                 "version": v, "day": day})
            self.assertEqual(s, 201, a)

    def scan(self, deployment_id, *running, day=0):
        return self.post(f"/deployments/{deployment_id}/scans", SCANNER, {"day": day, "packages": [
            {"ecosystem": e, "package": p, "version": v} for e, p, v in running]})

    def advise(self, advisory_id, ecosystem, package, fixed, severity=50, introduced=None, day=0):
        s, a = self.post("/advisories", FEED, {
            "advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
            "ranges": [{"introduced": introduced, "fixed": fixed}], "severity": severity,
            "likelihood": 10, "day": day})
        self.assertEqual(s, 201, a)
        return a

    def test_ecosystems_and_records(self):
        self.rel("heron", "libz", "2.0", "2.1")
        self.rel("plain", "libz", "1.0.0")
        s, a = self.post("/releases", FEED, {"ecosystem": "heron", "package": "libz",
                                             "version": "2.0.0", "day": 0})
        self.assertEqual((s, a["error"]["code"]), (409, "already_released"))
        s, a = self.post("/releases", FEED, {"ecosystem": "pip", "package": "libz",
                                             "version": "1.0.0", "day": 0})
        self.assertEqual(s, 422)
        s, a = self.post("/releases", FEED, {"ecosystem": "heron", "package": "libz",
                                             "version": "1.0.0-rc1", "day": 0})
        self.assertEqual(s, 422)
        a = self.advise("A1", "heron", "libz", "2.1")
        self.assertEqual(a["advisory"]["ecosystem"], "heron")
        s, a = self.scan("d1", ("heron", "libz", "2.0.0"), ("plain", "libz", "1.0.0"))
        self.assertEqual(s, 200)
        self.assertEqual(a["deployment"]["packages"], [
            {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        rows = self.call("GET", "/exposures", OPS)[1]["exposures"]
        self.assertEqual([(r["ecosystem"], r["package"], r["version"]) for r in rows],
                         [("heron", "libz", "2.0.0")])
        self.assertEqual(self.call("GET", "/exposures?ecosystem=plain", OPS)[1]["exposures"],
                         [])
        self.assertEqual(len(self.call("GET", "/exposures?ecosystem=heron", OPS)[1]
                             ["exposures"]), 1)
        self.assertEqual(self.call("GET", "/exposures?ecosystem=pip", OPS)[0], 422)
        # a range bound must be a version of the advisory's ecosystem
        s, _ = self.post("/advisories", FEED, {
            "advisory_id": "A2", "ecosystem": "heron", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.0.0-rc.1"}], "severity": 5,
            "likelihood": 1, "day": 0})
        self.assertEqual(s, 422)
        s, _ = self.scan("d1", ("heron", "libz", "2.0"), ("heron", "libz", "2.1"))
        self.assertEqual(s, 422)
        s, a = self.scan("d1", ("heron", "libz", "2.2"))
        self.assertEqual(a["error"]["code"], "unknown_release")

    def test_yanks(self):
        self.rel("wren", "libz", "1.0.0", "1.1.0", "1.2.0")
        self.advise("A1", "wren", "libz", "1.1.0")
        self.scan("d3", ("wren", "libz", "1.0.0"))
        s, a = self.post("/yanks", FEED, {"ecosystem": "wren", "package": "libz",
                                          "version": "1.1.0+meta", "day": 0})
        self.assertEqual((s, a), (200, {"yank": {"ecosystem": "wren", "package": "libz",
                                                 "version": "1.1.0", "day": 0}}))
        s, a = self.post("/yanks", FEED, {"ecosystem": "wren", "package": "libz",
                                          "version": "1.1.0", "day": 0})
        self.assertEqual(a["error"]["code"], "already_yanked")
        s, a = self.post("/yanks", FEED, {"ecosystem": "wren", "package": "libz",
                                          "version": "1.3.0", "day": 0})
        self.assertEqual(a["error"]["code"], "unknown_release")
        self.assertEqual(self.post("/yanks", OPS, {"package": "libz", "version": "1.0.0",
                                                   "day": 0})[0], 403)
        # a scan may still report a yanked release
        self.assertEqual(self.scan("d2", ("wren", "libz", "1.1.0"))[0], 200)
        upgrades = self.post("/plans", OPS, {"day": 0, "slots": 2})[1]["plan"]["upgrades"]
        self.assertEqual([(u["deployment_id"], u["version"]) for u in upgrades],
                         [("d3", "1.2.0")])

    def test_freezes(self):
        body = {"deployment_id": "d1", "from": 1, "until": 3, "day": 0}
        s, a = self.post("/freezes", "tok-t1", body)
        self.assertEqual((s, a), (201, {"freeze": body}))
        self.assertEqual(self.post("/freezes", "tok-t2", body)[0], 404)
        self.assertEqual(self.post("/freezes", OPS, {**body, "deployment_id": "d9"})[0], 404)
        self.assertEqual(self.post("/freezes", FEED, body)[0], 403)
        for bad in ({**body, "from": -1}, {**body, "until": 0}, {**body, "extra": 1},
                    {"deployment_id": "d1", "from": 1, "day": 0}):
            self.assertEqual(self.post("/freezes", OPS, bad)[0], 422, bad)
        self.assertEqual(self.post("/freezes", OPS, {**body, "from": 5, "until": 5,
                                                     "day": 5})[0], 201)
        # d3 (every day) frozen on day 6..7: no plan upgrades it there
        self.rel("plain", "libz", "1.0.0", "1.1.0", day=5)
        self.advise("A1", "plain", "libz", "1.1.0", day=5)
        self.scan("d3", ("plain", "libz", "1.0.0"), day=5)
        self.post("/freezes", OPS, {"deployment_id": "d3", "from": 6, "until": 7, "day": 5})
        self.assertEqual(self.post("/plans", OPS, {"day": 6, "slots": 5})[1]["plan"]["upgrades"],
                         [])
        self.assertEqual(len(self.post("/plans", OPS, {"day": 8, "slots": 5})[1]["plan"]
                             ["upgrades"]), 1)

    def test_slots_shared(self):
        self.rel("crane", "libq", "1.0-1", "1.0-2")
        self.advise("A1", "crane", "libq", "1.0-2")
        for d in ("d1", "d2", "d3"):
            self.scan(d, ("crane", "libq", "1.0-1"))
        upgrades = self.post("/plans", OPS, {"day": 0, "slots": 1})[1]["plan"]["upgrades"]
        self.assertEqual(sorted(u["deployment_id"] for u in upgrades), ["d1", "d2", "d3"])
        self.assertTrue(all(u["version"] == "1.0-2" for u in upgrades))

    def test_plain_does_not_share(self):
        self.rel("plain", "libp", "1.0.0", "1.0.1")
        self.advise("A1", "plain", "libp", "1.0.1")
        for d in ("d1", "d2", "d3"):
            self.scan(d, ("plain", "libp", "1.0.0"))
        upgrades = self.post("/plans", OPS, {"day": 0, "slots": 2})[1]["plan"]["upgrades"]
        self.assertEqual(len(upgrades), 2)

    def test_stage1_export_imports(self):
        """A document in the stage-1 service's format (signed with its key) restores, every
        package in plain, and its responses repeat exactly."""
        records = [{"k": "reset", "body": RESET},
                   {"k": "idem", "c": "feed", "key": "r1", "p": "/releases",
                    "b": service_module.canonical({"package": "libz", "version": "1.0.0",
                                                   "day": 0}),
                    "s": 201, "r": {"release": {"package": "libz", "version": "1.0.0",
                                                "day": 0}},
                    "e": {"op": "release", "package": "libz", "version": "1.0.0", "day": 0}},
                   {"k": "idem", "c": "scanner", "key": "s1", "p": "/deployments/d1/scans",
                    "b": service_module.canonical({"day": 1, "packages": [
                        {"package": "libz", "version": "1.0.0"}]}),
                    "s": 200, "r": {"deployment": {"deployment_id": "d1"}},
                    "e": {"op": "scan", "deployment_id": "d1", "day": 1,
                          "packages": [["libz", "1.0.0"]]}}]
        fmt = "exposure-service/stage-1"
        document = {"format": fmt, "records": records,
                    "signature": service_module.sign(records, fmt)}
        self.assertEqual(self.call("POST", "/_test/import", body=document)[0], 204)
        dep = self.call("GET", "/deployments/d1", OPS)[1]["deployment"]
        self.assertEqual(dep["packages"], [{"ecosystem": "plain", "package": "libz",
                                            "version": "1.0.0"}])
        self.assertEqual(self.post("/releases", FEED, {"package": "libz", "version": "1.0.0",
                                                       "day": 0}, key="r1"),
                         (201, {"release": {"package": "libz", "version": "1.0.0", "day": 0}}))
        self.assertEqual(self.post("/releases", FEED, {"ecosystem": "plain", "package": "libz",
                                                       "version": "1.0.0", "day": 1})[1]
                         ["error"]["code"], "already_released")
        self.assertEqual(self.call("GET", "/summary", OPS)[1]["day"], 1)
        exported = self.call("GET", "/_test/export")[1]
        self.assertEqual(exported["format"], "exposure-service/stage-2")
        self.restart()
        self.assertEqual(self.call("GET", "/deployments/d1", OPS)[1]["deployment"], dep)
        forged = dict(document, signature="0" * 64)
        self.assertEqual(self.call("POST", "/_test/import", body=forged)[0], 422)

    def test_dashboard_is_served_without_token(self):
        s, page = self.svc.handle("GET", "/dashboard", {}, b"")
        self.assertEqual(s, 200)
        for testid in ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
                       "summary-day", "summary-open-exposures", "summary-overdue",
                       "summary-exploited-open", "summary-risk", "exposures-ecosystem",
                       '"exposures"'):
            self.assertIn(testid, page)
        self.assertNotIn("http://", page.replace('lang="en"', ""))
        self.assertNotIn("https://", page)


if __name__ == "__main__":
    unittest.main()
