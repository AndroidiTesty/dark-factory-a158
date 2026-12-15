"""Stage-3 rules against `Service.handle`, in process (python -m unittest discover -s tests)."""
from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))

import service as service_module  # noqa: E402
from test_service import FEED, OPS, RESET, SCANNER, Base  # noqa: E402


class Stage3(Base):
    def rel(self, package, version, *requires, day=0, ecosystem="wren"):
        s, a = self.post("/releases", FEED, {
            "ecosystem": ecosystem, "package": package, "version": version, "day": day,
            "requires": [{"package": p, "range": {"introduced": i, "fixed": f}}
                         for p, i, f in requires]})
        self.assertEqual(s, 201, a)
        return a["release"]

    def scan(self, deployment_id, day=0, **running):
        s, a = self.post(f"/deployments/{deployment_id}/scans", SCANNER, {
            "day": day, "packages": [{"ecosystem": "wren", "package": p, "version": v}
                                     for p, v in sorted(running.items())]})
        self.assertEqual(s, 200, a)
        return a

    def advise(self, advisory_id, package, fixed, severity=80, day=0, introduced=None):
        s, a = self.post("/advisories", FEED, {
            "advisory_id": advisory_id, "ecosystem": "wren", "package": package,
            "ranges": [{"introduced": introduced, "fixed": fixed}], "severity": severity,
            "likelihood": 100, "day": day})
        self.assertEqual(s, 201, a)

    def exposures(self, query=""):
        s, a = self.call("GET", "/exposures" + query, OPS)
        self.assertEqual(s, 200, a)
        return a["exposures"]

    # ---- requirements ------------------------------------------------------------------

    def test_requires_is_validated_and_recorded(self):
        made = self.rel("api", "1.0.0", ("libz", "1.0.0", "2.0.0"))
        self.assertEqual(made["requires"],
                         [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        self.assertEqual(self.rel("libz", "1.0.0")["requires"], [])
        base = {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0}
        bad = [
            [{"package": "app", "range": {"introduced": None, "fixed": None}}],
            [{"package": "x", "range": {"introduced": None, "fixed": None}}] * 2,
            [{"package": f"p{i}", "range": {"introduced": None, "fixed": None}}
             for i in range(11)],
            [{"package": "x", "range": {"introduced": "1.0", "fixed": None}}],
            [{"package": "x", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
            [{"package": "x", "range": {"introduced": None}}],
            [{"package": "x", "range": {"introduced": None, "fixed": None}, "extra": 1}],
            [{"package": "X", "range": {"introduced": None, "fixed": None}}],
            "nope",
        ]
        for requires in bad:
            self.assertEqual(self.post("/releases", FEED, {**base, "requires": requires})[0],
                             422, requires)
        self.assertEqual(self.post("/releases", FEED, {**base, "requires": [
            {"package": f"p{i}", "range": {"introduced": None, "fixed": None}}
            for i in range(10)]})[0], 201)

    def test_via(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.1.0")
        self.rel("api", "1.0.0", ("libz", "1.0.0", "2.0.0"))
        self.rel("worker", "1.0.0", ("libz", None, None))
        self.rel("mid", "1.0.0", ("libz", None, None))
        self.rel("top", "1.0.0", ("mid", None, None))
        self.rel("a", "1.0.0", ("b", None, None))
        self.rel("b", "1.0.0", ("a", None, None), ("libz", None, None))
        self.advise("A1", "libz", "1.1.0")
        self.scan("d3", api="1.0.0", worker="1.0.0", libz="1.0.0")
        self.assertEqual([(e["package"], e["via"]) for e in self.exposures()],
                         [("libz", ["api", "worker"])])
        # a chain through mid, and requirements are followed whatever their range
        self.scan("d3", day=1, top="1.0.0", mid="1.0.0", libz="1.0.0", api="1.0.0")
        self.assertEqual(self.exposures()[0]["via"], ["api", "top"])
        # the package itself when top-level
        self.scan("d3", day=2, libz="1.0.0")
        self.assertEqual(self.exposures()[0]["via"], ["libz"])
        # a cycle: nothing top-level reaches libz
        self.scan("d3", day=3, a="1.0.0", b="1.0.0", libz="1.0.0")
        self.assertEqual(self.exposures()[0]["via"], [])
        # opened by a publication: via from what the deployment runs
        self.scan("d2", day=3, api="1.0.0", libz="1.0.0")
        self.advise("A2", "libz", "1.1.0", day=3)
        self.assertEqual([e["via"] for e in self.exposures("?deployment_id=d2")],
                         [["api"], ["api"]])

    # ---- plans -------------------------------------------------------------------------

    def spec_example(self):
        """The stage-3 example: libz, api and worker at 1.0.0 on d3 (every day)."""
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            self.rel("libz", v)
        self.rel("api", "1.0.0", ("libz", None, "1.1.0"))
        self.rel("worker", "1.0.0", ("libz", None, "1.1.0"))
        self.rel("api", "2.0.0", ("libz", "1.1.0", None))
        self.rel("worker", "2.0.0", ("libz", "1.1.0", "2.0.0"))
        self.advise("A1", "libz", "1.1.0")
        self.scan("d3", libz="1.0.0", api="1.0.0", worker="1.0.0")

    def test_spec_example_three_slots(self):
        self.spec_example()
        upgrades = self.post("/plans", OPS, {"day": 1, "slots": 3})[1]["plan"]["upgrades"]
        self.assertEqual(sorted((u["package"], u["version"]) for u in upgrades),
                         [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")])

    def test_spec_example_two_slots(self):
        self.spec_example()
        upgrades = self.post("/plans", OPS, {"day": 1, "slots": 2})[1]["plan"]["upgrades"]
        self.assertEqual(upgrades, [])

    def test_rule3_requirement_on_an_upgraded_package(self):
        """libz 2.0.0 is outside what api requires: the plan moves libz to 1.1.0."""
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            self.rel("libz", v)
        self.rel("api", "1.0.0", ("libz", "1.0.0", "2.0.0"))
        self.advise("A1", "libz", "1.1.0")
        self.scan("d3", api="1.0.0", libz="1.0.0")
        upgrades = self.post("/plans", OPS, {"day": 0, "slots": 1})[1]["plan"]["upgrades"]
        self.assertEqual([(u["package"], u["version"]) for u in upgrades], [("libz", "1.1.0")])

    def test_rule3_requirement_of_an_upgraded_package(self):
        """api 2.0.0 requires a package the deployment does not run: never planned."""
        self.rel("api", "1.0.0")
        self.rel("api", "2.0.0", ("other", None, None))
        self.advise("A1", "api", "2.0.0")
        self.scan("d3", api="1.0.0")
        self.assertEqual(self.post("/plans", OPS, {"day": 0, "slots": 3})[1]["plan"]
                         ["upgrades"], [])

    # ---- reading the past --------------------------------------------------------------

    def test_as_of(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.1.0")
        self.rel("api", "1.0.0", ("libz", None, None))
        self.advise("A1", "libz", "1.1.0", severity=95)
        self.scan("d3", day=0, libz="1.0.0", api="1.0.0")
        self.scan("d3", day=2, libz="1.1.0", api="1.0.0")
        self.post("/deployments/d3/changes", OPS, {"day": 3, "criticality": 4, "windows": [2]})
        self.scan("d1", day=3, libz="1.0.0")
        self.post("/advisories/A1/exploited", FEED, {"day": 9})
        self.post("/deployments/d1/changes", OPS, {"day": 10, "criticality": 5})
        self.post("/deployments/d2/changes", OPS, {"day": 11, "criticality": 2})
        past = self.exposures("?as_of=1")
        self.assertEqual([(e["deployment_id"], e["version"], e["via"], e["exploited"],
                           e["overdue"]) for e in past],
                         [("d3", "1.0.0", ["api"], False, False)])
        self.assertEqual(self.exposures("?as_of=2"), [])
        rows = self.exposures("?as_of=9")
        self.assertEqual([(e["deployment_id"], e["exploited"], e["overdue"]) for e in rows],
                         [("d1", True, False)])
        rows = self.exposures("?as_of=10")
        self.assertEqual([(e["deployment_id"], e["exploited"], e["overdue"]) for e in rows],
                         [("d1", True, False)])         # opened day 3, fix by 10
        rows = self.exposures("?as_of=11")
        self.assertEqual([(e["deployment_id"], e["overdue"]) for e in rows], [("d1", True)])
        s9 = self.call("GET", "/summary?as_of=9", OPS)[1]
        self.assertEqual(s9, {"day": 9, "open_exposures": 1, "overdue": 0, "exploited_open": 1,
                              "risk": 3 * 95 * 10})
        s1 = self.call("GET", "/summary?as_of=1", OPS)[1]
        self.assertEqual(s1["risk"], 1 * 95)
        s10 = self.call("GET", "/summary?as_of=10", OPS)[1]
        self.assertEqual(s10["risk"], 5 * 95 * 10)
        self.assertEqual(self.call("GET", "/summary?as_of=11", OPS)[1]["risk"], 5 * 95 * 10 * 5)
        dep = self.call("GET", "/deployments/d3?as_of=1", OPS)[1]["deployment"]
        self.assertEqual((dep["criticality"], dep["windows"], dep["last_scan_day"],
                          [p["version"] for p in dep["packages"]]),
                         (1, [0, 1, 2, 3, 4, 5, 6], 0, ["1.0.0", "1.0.0"]))
        dep = self.call("GET", "/deployments/d3?as_of=3", OPS)[1]["deployment"]
        self.assertEqual((dep["criticality"], dep["windows"], dep["last_scan_day"]),
                         (4, [2], 2))
        dep = self.call("GET", "/deployments/d2?as_of=5", OPS)[1]["deployment"]
        self.assertIsNone(dep["last_scan_day"])
        # validation: range, text, and order after limit/after
        for q in ("as_of=12", "as_of=-1", "as_of=x", "as_of=1.0", "as_of="):
            self.assertEqual(self.call("GET", f"/exposures?{q}", OPS)[0], 422, q)
            self.assertEqual(self.call("GET", f"/summary?{q}", OPS)[0], 422, q)
            self.assertEqual(self.call("GET", f"/deployments/d1?{q}", OPS)[0], 422, q)
        self.assertEqual(self.call("GET", "/deployments/d9?as_of=x", OPS)[0], 404)
        self.assertEqual(self.call("GET", "/exposures?limit=0&as_of=1", OPS)[1]["error"]
                         ["message"], "limit must be an integer from 1 to 500")
        # paging and filters with as_of
        self.assertEqual(self.exposures("?as_of=1&deployment_id=d1"), [])
        self.assertEqual(self.exposures("?as_of=1&ecosystem=plain"), [])
        self.assertEqual(self.exposures("?as_of=1&after=d3/A1"), [])
        # the history survives a restart
        before = [self.exposures(f"?as_of={d}") for d in range(12)]
        self.restart()
        self.assertEqual([self.exposures(f"?as_of={d}") for d in range(12)], before)
        self.assertEqual(self.call("GET", "/deployments/d3?as_of=1", OPS)[1]["deployment"]
                         ["criticality"], 1)

    def test_stage2_import_sets_a_floor(self):
        records = [{"k": "reset", "body": RESET},
                   {"k": "idem", "c": "feed", "key": "r1", "p": "/releases",
                    "b": service_module.canonical({"ecosystem": "heron", "package": "libz",
                                                   "version": "2.0", "day": 4}),
                    "s": 201, "r": {"release": {"ecosystem": "heron", "package": "libz",
                                                "version": "2.0", "day": 4}},
                    "e": {"op": "release", "ecosystem": "heron", "package": "libz",
                          "version": "2.0", "day": 4}}]
        fmt = "exposure-service/stage-2"
        document = {"format": fmt, "records": records,
                    "signature": service_module.sign(records, fmt)}
        self.assertEqual(self.call("POST", "/_test/import", body=document)[0], 204)
        self.assertEqual(self.call("GET", "/summary?as_of=3", OPS)[0], 422)
        self.assertEqual(self.call("GET", "/summary?as_of=4", OPS)[0], 200)
        self.assertEqual(self.post("/releases", FEED, {"ecosystem": "heron", "package": "libz",
                                                       "version": "2.0", "day": 4}, key="r1"),
                         (201, {"release": {"ecosystem": "heron", "package": "libz",
                                            "version": "2.0", "day": 4}}))
        self.assertEqual(self.post("/releases", FEED, {"ecosystem": "heron", "package": "libz",
                                                       "version": "2.0.0", "day": 5})[1]
                         ["error"]["code"], "already_released")
        self.restart()
        self.assertEqual(self.call("GET", "/summary?as_of=3", OPS)[0], 422)
        exported = self.call("GET", "/_test/export")[1]
        self.assertEqual(self.call("POST", "/_test/import", body=exported)[0], 204)
        self.assertEqual(self.call("GET", "/summary?as_of=3", OPS)[0], 422)


class StartPolicy3(Stage3):
    policy = "start"

    def test_start_policy_spec_example(self):
        self.spec_example()
        upgrades = self.post("/plans", OPS, {"day": 1, "slots": 3})[1]["plan"]["upgrades"]
        self.assertEqual(sorted((u["package"], u["version"]) for u in upgrades),
                         [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")])


if __name__ == "__main__":
    unittest.main()
