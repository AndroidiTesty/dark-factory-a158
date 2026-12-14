"""Stage-3 behaviour: requires, via, rules 3-4 with requirements, reading the past, import."""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_service import FLEET, Base  # noqa: E402
from exposure_service import core, planner  # noqa: E402


def req(pkg, lo, hi):
    return {"package": pkg, "range": {"introduced": lo, "fixed": hi}}


class Stage3(Base):
    def rel(self, pkg, version, *requires, eco="wren", day=0, expect=201):
        s, body = self.call("POST", "/releases", "F", {
            "ecosystem": eco, "package": pkg, "version": version, "day": day,
            "requires": list(requires)})
        self.assertEqual(s, expect, body)
        return body

    def scan(self, did, day, eco="wren", **running):
        return self.call("POST", f"/deployments/{did}/scans", "S", {"day": day, "packages": [
            {"ecosystem": eco, "package": p, "version": v} for p, v in sorted(running.items())]})

    def advise(self, aid, pkg, fixed, sev=80, day=0, eco="wren", intro=None):
        self.assertEqual(self.call("POST", "/advisories", "F", {
            "advisory_id": aid, "ecosystem": eco, "package": pkg,
            "ranges": [{"introduced": intro, "fixed": fixed}], "severity": sev,
            "likelihood": 100, "day": day})[0], 201)


class Requires(Stage3):
    def test_validation(self):
        got = self.rel("api", "1.0.0", req("libz", "1.0.0", "2.0.0"))
        self.assertEqual(got["release"]["requires"], [req("libz", "1.0.0", "2.0.0")])
        self.assertEqual(self.rel("libz", "1.0.0")["release"]["requires"], [])
        for bad in ([req("api", None, None)],                      # own package
                    [req("x", None, None), req("x", None, None)],  # twice
                    [req("x", "2.0.0", "1.0.0")],                  # introduced not older
                    [req("x", "1.0", None)],                       # not a wren version
                    [req("X", None, None)],                        # bad name
                    [{"package": "x"}], [{"package": "x", "range": {}, "y": 1}],
                    [req(f"p{i}", None, None) for i in range(11)], "x", None):
            s, _ = self.call("POST", "/releases", "F", {
                "ecosystem": "wren", "package": "api", "version": "9.0.0", "day": 0,
                "requires": bad})
            self.assertEqual(s, 422, bad)


class Via(Stage3):
    def test_diamond_cycle_and_tops(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.1.0")
        self.rel("mid", "1.0.0", req("libz", None, None))
        self.rel("api", "1.0.0", req("mid", None, None), req("libz", "9.0.0", None))
        self.rel("worker", "1.0.0", req("mid", None, None))
        self.rel("a", "1.0.0", req("b", None, None))
        self.rel("b", "1.0.0", req("a", None, None), req("libz", None, None))
        self.advise("A1", "libz", "1.1.0")
        self.scan("d3", 0, api="1.0.0", worker="1.0.0", mid="1.0.0", libz="1.0.0")
        e = self.call("GET", "/exposures", "O")[1]["exposures"]
        self.assertEqual([(x["package"], x["via"]) for x in e], [("libz", ["api", "worker"])])
        # a requirement that does not hold is still an edge; libz alone is top-level
        self.scan("d3", 1, libz="1.0.0")
        e = self.call("GET", "/exposures", "O")[1]["exposures"]
        self.assertEqual(e[0]["via"], ["libz"])
        # a cycle with no top-level entry reaches nothing (DECISIONS 12)
        self.scan("d3", 2, a="1.0.0", b="1.0.0", libz="1.0.0")
        e = self.call("GET", "/exposures", "O")[1]["exposures"]
        self.assertEqual(e[0]["via"], [])
        # the past keeps the via it had
        past = self.call("GET", "/exposures?as_of=0", "O")[1]["exposures"]
        self.assertEqual(past[0]["via"], ["api", "worker"])


class Rules(Stage3):
    def spec_example(self):
        """stage 3, Plans: libz/api/worker at 1.0.0 on d3 (every day in its window)."""
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            self.rel("libz", v)
        self.rel("api", "1.0.0", req("libz", None, "1.1.0"))
        self.rel("worker", "1.0.0", req("libz", None, "1.1.0"))
        self.rel("api", "2.0.0", req("libz", "1.1.0", None))
        self.rel("worker", "2.0.0", req("libz", "1.1.0", "2.0.0"))
        self.advise("A1", "libz", "1.1.0")
        self.scan("d3", 0, libz="1.0.0", api="1.0.0", worker="1.0.0")

    def test_spec_example_three_and_two_slots(self):
        self.spec_example()
        st = self.svc.state
        for mode in ("baseline", "default"):
            ups = planner.plan(st, 0, 3, mode)
            self.assertEqual(sorted((u["package"], u["version"]) for u in ups),
                             [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")], mode)
            self.assertEqual(planner.plan(st, 0, 2, mode), [], mode)

    def test_requirement_on_an_upgraded_package(self):
        """libz 2.0.0 would break what api requires: the plan moves libz to 1.1.0."""
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            self.rel("libz", v)
        self.rel("api", "1.0.0", req("libz", "1.0.0", "2.0.0"))
        self.advise("A1", "libz", "1.1.0")
        self.scan("d3", 0, api="1.0.0", libz="1.0.0")
        for mode in ("baseline", "default"):
            ups = planner.plan(self.svc.state, 0, 1, mode)
            self.assertEqual([(u["package"], u["version"]) for u in ups], [("libz", "1.1.0")])

    def test_new_release_needs_a_package_not_run(self):
        self.rel("libz", "1.0.0")
        self.rel("libz", "1.1.0", req("helper", None, None))
        self.advise("A1", "libz", "1.1.0")
        self.scan("d3", 0, libz="1.0.0")
        for mode in ("baseline", "default"):
            self.assertEqual(planner.plan(self.svc.state, 0, 5, mode), [], mode)


class Past(Stage3):
    """as_of reads agree with what live reads said at the end of each day."""

    def test_recorded_history(self):
        rng = random.Random(5)
        vers = ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]
        for p in ("libz", "api"):
            for v in vers:
                self.rel(p, v, *([req("libz", None, "2.0.0")] if p == "api" and v < "2"
                                 else []))
        for i in range(6):
            self.advise(f"A{i}", rng.choice(("libz", "api")), rng.choice(vers[1:]),
                        sev=rng.choice((20, 50, 75, 95)))
        ends = {}
        for day in range(0, 30):
            if day % 4 == 3:
                continue      # a day with no requests at all
            for _ in range(2):
                d = rng.choice(("d1", "d2", "d3"))
                self.scan(d, day, libz=rng.choice(vers), api=rng.choice(vers))
            if rng.random() < 0.3:
                self.call("POST", f"/advisories/A{rng.randrange(6)}/exploited", "F",
                          {"day": day})
            if rng.random() < 0.3:
                self.call("POST", "/deployments/d1/changes", "O",
                          {"day": day, "criticality": rng.randint(1, 5)})
            ends[day] = (self.call("GET", "/exposures?limit=500", "O")[1],
                         self.call("GET", "/summary", "O")[1],
                         self.call("GET", "/deployments/d1", "O")[1])
        self.restart()
        last = max(ends)
        for day in range(0, last + 1):
            src = ends.get(day) or ends[max(d for d in ends if d < day)]
            ex = self.call("GET", f"/exposures?limit=500&as_of={day}", "O")[1]
            want = [dict(e, overdue=day > e["fix_by"]) for e in src[0]["exposures"]]
            self.assertEqual(ex["exposures"], want, day)
            summ = self.call("GET", f"/summary?as_of={day}", "O")[1]
            if day in ends:
                self.assertEqual(summ, src[1], day)
            else:
                self.assertEqual((summ["day"], summ["open_exposures"]),
                                 (day, src[1]["open_exposures"]), day)
            self.assertEqual(self.call("GET", f"/deployments/d1?as_of={day}", "O")[1], src[2],
                             day)
        # paging as of a past day walks the same rows
        rows, after = [], None
        while True:
            q = "/exposures?limit=1&as_of=5" + (f"&after={after}" if after else "")
            page = self.call("GET", q, "O")[1]
            rows += page["exposures"]
            if not page["has_more"]:
                break
            after = f"{rows[-1]['deployment_id']}/{rows[-1]['advisory_id']}"
        self.assertEqual(rows, self.call("GET", "/exposures?limit=500&as_of=5", "O")[1][
            "exposures"])

    def test_validation_and_order(self):
        self.rel("libz", "1.0.0", day=3)
        for q in ("as_of=4", "as_of=-1", "as_of=x", "as_of=", "as_of=1&as_of=2", "as_of=1.0"):
            self.assertEqual(self.code(self.call("GET", f"/summary?{q}", "O")),
                             (422, "validation_failed"), q)
            self.assertEqual(self.call("GET", f"/exposures?{q}", "O")[0], 422, q)
            self.assertEqual(self.call("GET", f"/deployments/d1?{q}", "O")[0], 422, q)
        self.assertEqual(self.code(self.call("GET", "/summary?as_of=x", "tt1")),
                         (403, "forbidden"))
        self.assertEqual(self.code(self.call("GET", "/deployments/zz?as_of=x", "O")),
                         (404, "not_found"))
        self.assertEqual(self.code(self.call("GET", "/exposures?limit=0&as_of=x", "O")),
                         (422, "validation_failed"))
        self.assertEqual(self.call("GET", "/summary?as_of=3", "O")[0], 200)
        self.assertEqual(self.call("GET", "/summary?as_of=0", "O")[1]["day"], 0)


class Import(Stage3):
    def test_stage2_export_floor_and_replay(self):
        log = [{"k": "base", "reset": FLEET},
               {"k": "release", "ecosystem": "wren", "package": "libz", "version": "1.0.0",
                "day": 4, "ok": True,
                "i": ["feed", "r1", "POST", "/releases", "h1", 201, '{"release":{}}']}]
        doc = {"format": core.STAGE2_FORMAT, "log": log, "seal": core.seal(log)}
        self.assertEqual(self.call("POST", "/_test/import", None, doc)[0], 204)
        self.assertEqual(self.code(self.call("GET", "/summary?as_of=3", "O")),
                         (422, "validation_failed"))
        self.assertEqual(self.call("GET", "/summary?as_of=4", "O")[0], 200)
        self.assertEqual(self.svc.state.idem[("feed", "r1")][3:], (201, '{"release":{}}'))
        # our own stage-3 export keeps the floor through another import
        own = self.call("GET", "/_test/export", None)[1]
        self.assertEqual(own["format"], core.EXPORT_FORMAT)
        self.call("POST", "/_test/reset", None, FLEET)
        self.assertEqual(self.call("POST", "/_test/import", None, own)[0], 204)
        self.assertEqual(self.call("GET", "/summary?as_of=3", "O")[0], 422)
        self.restart()
        self.assertEqual(self.call("GET", "/summary?as_of=3", "O")[0], 422)


if __name__ == "__main__":
    unittest.main()
