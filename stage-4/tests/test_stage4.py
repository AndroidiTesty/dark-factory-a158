"""Stage-4 behaviour: amendments, withdrawals, late flags, late scans, known, acceptances."""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_service import FLEET, Base  # noqa: E402
from exposure_service import core  # noqa: E402
from exposure_service.state4 import INF  # noqa: E402


class Stage4(Base):
    def setUp(self):
        super().setUp()
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.call("POST", "/releases", "F", {"package": "libz", "version": v, "day": 0})
        self.assertEqual(self.call("POST", "/advisories", "F", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50,
            "likelihood": 10, "day": 0})[0], 201)
        self.scan("d3", 0, "1.0.0")

    def scan(self, did, day, version):
        return self.call("POST", f"/deployments/{did}/scans", "S", {
            "day": day, "packages": [] if version is None else
            [{"package": "libz", "version": version}]})

    def listed(self, q=""):
        return self.call("GET", "/exposures" + q, "O")[1]["exposures"]


class Revisions(Stage4):
    def test_amend_withdraw_and_order(self):
        self.scan("d1", 2, "1.1.0")
        s, got = self.call("POST", "/advisories/A1/amendments", "F", {
            "day": 3, "ranges": [{"introduced": None, "fixed": "1.2.0"}]})
        self.assertEqual((s, got["advisory"]["amended_day"], got["advisory"]["withdrawn_day"]),
                         (200, 3, None))
        self.assertEqual([(e["deployment_id"], e["opened_day"]) for e in self.listed()],
                         [("d1", 3), ("d3", 0)])
        self.call("POST", "/advisories/A1/amendments", "F", {"day": 4, "severity": 95})
        self.assertEqual([e["fix_by"] for e in self.listed()], [10, 7])
        self.assertEqual([e["fix_by"] for e in self.listed("?as_of=3")], [93, 90])
        for bad in ({"day": 5}, {"day": 5, "severity": 101}, {"day": 5, "x": 1},
                    {"day": 5, "ranges": []}):
            self.assertEqual(self.call("POST", "/advisories/A1/amendments", "F", bad)[0], 422)
        self.assertEqual(self.code(self.call("POST", "/advisories/ZZ/withdrawal", "F",
                                             {"day": 5})), (404, "not_found"))
        s, got = self.call("POST", "/advisories/A1/withdrawal", "F", {"day": 5})
        self.assertEqual((s, got["advisory"]["withdrawn_day"]), (200, 5))
        self.assertEqual(self.listed(), [])
        self.assertEqual(len(self.listed("?as_of=4")), 2)
        for path, body in (("/advisories/A1/amendments", {"day": 6, "severity": 1}),
                           ("/advisories/A1/withdrawal", {"day": 6}),
                           ("/advisories/A1/exploited", {"day": 6})):
            self.assertEqual(self.code(self.call("POST", path, "F", body)), (409, "withdrawn"))

    def test_since(self):
        self.call("POST", "/advisories", "F", {
            "advisory_id": "A2", "package": "libz",
            "ranges": [{"introduced": None, "fixed": None}], "severity": 10,
            "likelihood": 1, "day": 3})
        for bad in ({"day": 5, "since": 6}, {"day": 5, "since": -1}, {"day": 5, "since": "1"}):
            self.assertEqual(self.call("POST", "/advisories/A2/exploited", "F", bad)[0], 422)
        self.assertEqual(self.code(self.call("POST", "/advisories/A2/exploited", "F",
                                             {"day": 5, "since": 2})),
                         (409, "before_publication"))
        s, got = self.call("POST", "/advisories/A2/exploited", "F", {"day": 5, "since": 3})
        self.assertEqual((s, got["advisory"]["exploited_day"]), (200, 3))
        self.assertEqual(self.code(self.call("POST", "/advisories/A2/exploited", "F",
                                             {"day": 5, "since": 1})),
                         (409, "already_exploited"))
        # day 4 as known at its end: not exploited yet; as known now: exploited since 3
        rows = [e for e in self.listed("?as_of=4") if e["advisory_id"] == "A2"]
        self.assertTrue(rows[0]["exploited"])
        rows = [e for e in self.listed("?as_of=4&known=4") if e["advisory_id"] == "A2"]
        self.assertFalse(rows[0]["exploited"])


class LateScans(Stage4):
    def test_late_scan_rewrites_but_known_does_not(self):
        self.call("POST", "/releases", "F", {"package": "libq", "version": "1.0.0", "day": 20})
        before = self.listed("?as_of=8&known=19")
        s, _ = self.scan("d1", 6, "1.0.0")
        self.assertEqual(s, 200)
        rows = self.listed("?deployment_id=d1")
        self.assertEqual([(r["opened_day"], r["fix_by"]) for r in rows], [(6, 96)])
        self.assertEqual([e["deployment_id"] for e in self.listed("?as_of=6")], ["d1", "d3"])
        self.assertEqual([e["deployment_id"] for e in self.listed("?as_of=5")], ["d3"])
        self.assertEqual(self.listed("?as_of=8&known=19"), before)
        self.assertEqual(len(self.listed("?as_of=8&known=20")), 2)
        self.assertEqual(self.code(self.scan("d2", 5, None)), (409, "stale_time"))
        self.assertEqual(self.scan("d2", 6, None)[0], 200)
        self.assertEqual(self.call("GET", "/summary", "O")[1]["day"], 20)

    def test_late_scan_effect_until_later_scan_and_earlier_opening(self):
        self.scan("d1", 10, "1.1.0")
        self.scan("d1", 12, "1.0.0")              # exposed from 12
        self.assertEqual(self.listed("?deployment_id=d1")[0]["opened_day"], 12)
        self.scan("d1", 5, "1.0.0")               # late: exposed 5..9, then the day-10 scan
        self.assertEqual(self.listed("?deployment_id=d1")[0]["opened_day"], 12)
        self.assertEqual([e["deployment_id"] for e in self.listed("?as_of=7")], ["d1", "d3"])
        self.assertEqual([e["deployment_id"] for e in self.listed("?as_of=10")], ["d3"])
        self.scan("d1", 10, "1.0.0")              # same day, accepted later: wins day 10
        # the earlier day-10 scan still made a moment without the exposure: it reopens on 10
        self.assertEqual(self.listed("?deployment_id=d1")[0]["opened_day"], 10)
        self.assertEqual([e["deployment_id"] for e in self.listed("?as_of=10")], ["d1", "d3"])
        dep = self.call("GET", "/deployments/d1", "O")[1]["deployment"]
        self.assertEqual(dep["last_scan_day"], 12)

    def test_known_validation(self):
        self.call("POST", "/releases", "F", {"package": "libq", "version": "1.0.0", "day": 9})
        for q in ("known=3", "as_of=4&known=3", "as_of=4&known=10", "as_of=4&known=x",
                  "as_of=4&known=4&known=5", "as_of=x&known=4"):
            for path in ("/summary", "/exposures"):
                self.assertEqual(self.code(self.call("GET", f"{path}?{q}", "O")),
                                 (422, "validation_failed"), (path, q))
        self.assertEqual(self.call("GET", "/summary?as_of=4&known=9", "O")[0], 200)


class Acceptances(Stage4):
    def test_accept(self):
        body = {"deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": 5}
        s, got = self.call("POST", "/acceptances", "tt1", body)
        self.assertEqual((s, got), (201, {"acceptance": {
            "deployment_id": "d3", "advisory_id": "A1", "from": 5, "until": 20}}))
        self.assertEqual(self.listed()[0]["accepted_until"], 20)
        self.assertEqual(self.call("GET", "/summary", "O")[1]["risk"], 0)
        self.assertEqual(self.call("GET", "/summary?as_of=4", "O")[1]["risk"], 50)
        self.assertEqual(self.code(self.call("POST", "/acceptances", "tt2", body)),
                         (404, "not_found"))
        self.assertEqual(self.code(self.call("POST", "/acceptances", "O", {
            **body, "deployment_id": "d1"})), (409, "not_exposed"))
        self.assertEqual(self.code(self.call("POST", "/acceptances", "O", {
            **body, "advisory_id": "nope"})), (409, "not_exposed"))
        self.assertEqual(self.call("POST", "/acceptances", "O", {**body, "until": 4})[0], 422)
        for bad_id in ("a/b", "", "x" * 65, 7):
            self.assertEqual(self.code(self.call("POST", "/acceptances", "O", {
                **body, "advisory_id": bad_id})), (422, "validation_failed"), bad_id)
        self.assertEqual(self.code(self.call("POST", "/acceptances", "F", body)),
                         (403, "forbidden"))
        # accepted exposures are off the plan; the acceptance runs out after day 20
        self.call("POST", "/releases", "F", {"package": "libq", "version": "1.0.0", "day": 21})
        summ = self.call("GET", "/summary", "O")[1]
        self.assertEqual((summ["risk"], self.listed()[0]["accepted_until"]), (50, None))
        self.assertEqual(self.call("GET", "/summary?as_of=20", "O")[1]["risk"], 0)
        for mode in ("baseline", "default"):
            from exposure_service import planner  # pylint: disable=import-outside-toplevel
            self.assertEqual(len(planner.plan(self.svc.state, 21, 3, mode)), 1)
            self.assertEqual(planner.plan(self.svc.state, 7, 3, mode), [], mode)


class HugeDays(Stage4):
    def test_a_far_day_costs_nothing_per_day(self):
        import tracemalloc  # pylint: disable=import-outside-toplevel
        self.call("POST", "/acceptances", "O", {"deployment_id": "d3", "advisory_id": "A1",
                                                 "until": 50, "day": 3})
        tracemalloc.start()
        far = 2 ** 63
        self.assertEqual(self.call("POST", "/releases", "F", {"package": "x",
                                   "version": "1.0.0", "day": far})[0], 201)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        self.assertLess(peak, 2_000_000)
        self.assertEqual(self.call("GET", f"/summary?as_of={far - 1}", "O")[1]["risk"], 250)
        self.assertEqual(self.call("GET", "/summary?as_of=40", "O")[1]["risk"], 0)
        self.assertEqual(self.call("GET", "/summary?as_of=51", "O")[1]["risk"], 50)   # d3: 1 x 50, due 90
        self.assertEqual(self.call("GET", f"/summary?as_of=40&known={far}", "O")[1]["day"], 40)


class SummaryAdjust(Base):
    """Summaries of past views (end-of-day buckets adjusted for late scans and late flags)
    agree with working every exposure out again, for every (as_of, known)."""

    def test_random_history(self):
        rng = random.Random(3)
        vers = [f"1.{i}.0" for i in range(5)]
        for v in vers:
            self.call("POST", "/releases", "F", {"package": "p", "version": v, "day": 0})
        for i in range(8):
            self.call("POST", "/advisories", "F", {
                "advisory_id": f"A{i}", "package": "p",
                "ranges": [{"introduced": None, "fixed": rng.choice(vers[1:])}],
                "severity": rng.choice((20, 50, 80, 95)), "likelihood": 1, "day": 0})
        for day in range(1, 40):
            for _ in range(2):
                d = rng.choice(("d1", "d2", "d3"))
                back = rng.choice((0, 0, 0, 3, 9)) if day > 9 else 0
                self.call("POST", f"/deployments/{d}/scans", "S", {"day": day - back,
                          "packages": [{"package": "p", "version": rng.choice(vers)}]})
            r = rng.random()
            aid = f"A{rng.randrange(8)}"
            if r < 0.1:
                self.call("POST", f"/advisories/{aid}/exploited", "F",
                          {"day": day, "since": max(0, day - rng.randrange(5))})
            elif r < 0.2:
                self.call("POST", f"/advisories/{aid}/amendments", "F",
                          {"day": day, "severity": rng.choice((10, 60, 99))})
            elif r < 0.25:
                self.call("POST", f"/advisories/{aid}/withdrawal", "F", {"day": day})
            elif r < 0.4:
                self.call("POST", "/acceptances", "O", {"deployment_id": rng.choice(
                    ("d1", "d2", "d3")), "advisory_id": aid, "until": day + 4, "day": day})
            elif r < 0.5:
                self.call("POST", "/deployments/d2/changes", "O",
                          {"day": day, "criticality": rng.randint(1, 5)})
        st = self.svc.state
        for d in range(0, st.day):
            for k in sorted({d, min(st.day, d + 2), min(st.day, d + 10), st.day}):
                cut = st.cut_of(k) if k < st.day else INF
                got = self.call("GET", f"/summary?as_of={d}&known={k}", "O")[1]
                self.assertEqual(got, self.reference(st, d, cut), (d, k))

    @staticmethod
    def reference(st, d, cut):
        rows = [(did, r) for did in st.sorted_deps() for _, r in st.rows_of(did, d, cut)]
        risk = 0
        for did, r in rows:
            if r["accepted_until"] is not None:
                continue
            w = st.crit_at(did, d, cut)[0] * st.severity_at(r["advisory_id"], d, cut)
            w *= 10 if r["exploited"] else 1
            w *= 5 if r["overdue"] else 1
            risk += w
        return {"day": d, "open_exposures": len(rows),
                "overdue": sum(r["overdue"] for _, r in rows),
                "exploited_open": sum(r["exploited"] for _, r in rows), "risk": risk}


class Import(Base):
    def test_stage3_export_floors(self):
        log = [{"k": "base", "reset": FLEET},
               {"k": "release", "package": "libz", "version": "1.0.0", "day": 6, "ok": True,
                "i": ["feed", "r1", "POST", "/releases", "h1", 201, '{"release":{}}']}]
        doc = {"format": core.STAGE3_FORMAT, "log": log, "seal": core.seal(log)}
        self.assertEqual(self.call("POST", "/_test/import", None, doc)[0], 204)
        self.assertEqual(self.code(self.call("POST", "/deployments/d1/scans", "S", {
            "day": 5, "packages": []})), (409, "stale_time"))
        self.assertEqual(self.call("GET", "/summary?as_of=3", "O")[0], 200)
        self.assertEqual(self.call("GET", "/summary?as_of=3&known=5", "O")[0], 422)
        self.assertEqual(self.call("GET", "/summary?as_of=3&known=6", "O")[0], 200)
        self.restart()
        self.assertEqual(self.call("GET", "/summary?as_of=3&known=5", "O")[0], 422)
        self.assertEqual(self.svc.state.idem[("feed", "r1")][3:], (201, '{"release":{}}'))


if __name__ == "__main__":
    unittest.main()
