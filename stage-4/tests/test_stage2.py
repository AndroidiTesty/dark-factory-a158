"""Stage-2 behaviour: ecosystems, same versions, yanks, freezes, slots, stage-1 import."""
import json
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_service import FLEET, Base  # noqa: E402
from exposure_service import core, planner  # noqa: E402


class Ecosystems(Base):
    def rel(self, eco, pkg, *versions, day=0, expect=201):
        for v in versions:
            body = {"package": pkg, "version": v, "day": day}
            if eco is not None:
                body["ecosystem"] = eco
            self.assertEqual(self.call("POST", "/releases", "F", body)[0], expect, (eco, v))

    def scan(self, did, day, *running):
        return self.call("POST", f"/deployments/{did}/scans", "S", {"day": day, "packages": [
            {"ecosystem": e, "package": p, "version": v} for e, p, v in running]})

    def test_package_is_ecosystem_and_name(self):
        self.rel("wren", "libz", "1.0.0", "1.1.0")
        self.rel(None, "libz", "1.0.0")
        s, got = self.call("POST", "/releases", "F", {"ecosystem": "crane", "package": "libz",
                                                      "version": "1:2.0-1", "day": 0})
        self.assertEqual(got, {"release": {"ecosystem": "crane", "package": "libz",
                                           "version": "1:2.0-1", "day": 0,
                                           "requires": []}})
        self.assertEqual(self.code(self.call("POST", "/releases", "F", {
            "ecosystem": "pip", "package": "libz", "version": "1.0.0", "day": 0})),
            (422, "validation_failed"))
        self.assertEqual(self.code(self.call("POST", "/releases", "F", {
            "ecosystem": "heron", "package": "libz", "version": "1.0.0-1", "day": 0})),
            (422, "validation_failed"))
        s, got = self.scan("d1", 0, ("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0"),
                           ("crane", "libz", "0:1:2.0-1".split(":", 1)[1]))
        self.assertEqual(s, 200)
        self.assertEqual(got["deployment"]["packages"], [
            {"ecosystem": "crane", "package": "libz", "version": "1:2.0-1"},
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(self.code(self.scan("d1", 0, ("wren", "libz", "1.0.0"),
                                             ("wren", "libz", "1.1.0"))),
                         (422, "validation_failed"))

    def test_wrong_types_where_a_version_is_expected(self):
        self.rel("wren", "libz", "1.0.0")
        for bad in ([1, 2], {"a": 1}, 1, None, True):
            for path, body in (
                    ("/releases", {"ecosystem": "wren", "package": "libz", "version": bad,
                                   "day": 0}),
                    ("/yanks", {"ecosystem": "wren", "package": "libz", "version": bad,
                                "day": 0}),
                    ("/advisories", {"advisory_id": "A", "ecosystem": "wren",
                                     "package": "libz", "severity": 1, "likelihood": 1,
                                     "day": 0, "ranges": [{"introduced": bad, "fixed": None}]}),
                    ("/advisories", {"advisory_id": "A", "ecosystem": "wren",
                                     "package": "libz", "severity": 1, "likelihood": 1,
                                     "day": 0, "ranges": [{"introduced": None, "fixed": bad}]}),
                    ("/deployments/d1/scans", {"day": 0, "packages": [
                        {"ecosystem": "wren", "package": "libz", "version": bad}]})):
                if bad is None and path == "/advisories":
                    continue
                self.assertEqual(self.code(self.call("POST", path, "F" if path != (
                    "/deployments/d1/scans") else "S", body)), (422, "validation_failed"),
                    (path, bad))
        for bad in ([1], {"x": 1}, 3):
            self.assertEqual(self.call("POST", "/releases", "F", {
                "ecosystem": bad, "package": "libz", "version": "1.0.0", "day": 0})[0], 422)

    def test_same_version_written_two_ways(self):
        self.rel("heron", "libz", "2.0")
        self.assertEqual(self.code(self.call("POST", "/releases", "F", {
            "ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0})),
            (409, "already_released"))
        s, got = self.scan("d1", 0, ("heron", "libz", "0!2.0.0"))
        self.assertEqual((s, got["deployment"]["packages"][0]["version"]), (200, "0!2.0.0"))
        self.assertEqual(self.code(self.scan("d1", 0, ("heron", "libz", "2.0.1"))),
                         (409, "unknown_release"))

    def test_ranges_in_the_advisory_ecosystem_and_filter(self):
        self.rel("wren", "libz", "2.0.0-rc.1", "2.0.0")
        self.rel("crane", "libq", "1.0~rc1-1", "1.0-1")
        for aid, eco, pkg, fixed in (("A", "wren", "libz", "2.0.0"), ("B", "crane", "libq",
                                                                     "1.0-1")):
            self.assertEqual(self.call("POST", "/advisories", "F", {
                "advisory_id": aid, "ecosystem": eco, "package": pkg,
                "ranges": [{"introduced": None, "fixed": fixed}],
                "severity": 50, "likelihood": 10, "day": 0})[0], 201)
        self.scan("d1", 0, ("wren", "libz", "2.0.0-rc.1"), ("crane", "libq", "0:1.0~rc1-1"))
        self.scan("d2", 0, ("wren", "libz", "2.0.0+b.1"), ("crane", "libq", "1.0-1"))
        rows = self.call("GET", "/exposures", "O")[1]["exposures"]
        self.assertEqual([(r["deployment_id"], r["advisory_id"], r["ecosystem"], r["package"],
                           r["version"]) for r in rows],
                         [("d1", "A", "wren", "libz", "2.0.0-rc.1"),
                          ("d1", "B", "crane", "libq", "0:1.0~rc1-1")])
        rows = self.call("GET", "/exposures?ecosystem=crane", "O")[1]["exposures"]
        self.assertEqual([r["advisory_id"] for r in rows], ["B"])
        self.assertEqual(self.call("GET", "/exposures?ecosystem=plain", "O")[1]["exposures"],
                         [])
        for q in ("ecosystem=", "ecosystem=pip", "ecosystem=wren&ecosystem=crane"):
            self.assertEqual(self.call("GET", f"/exposures?{q}", "O")[0], 422, q)
        adv = self.call("GET", "/advisories/B", "O")[1]["advisory"]
        self.assertEqual(list(adv)[:3], ["advisory_id", "ecosystem", "package"])
        bad = {"advisory_id": "C", "ecosystem": "wren", "package": "libz",
               "ranges": [{"introduced": "2.0.0", "fixed": "2.0.0+b"}],
               "severity": 1, "likelihood": 1, "day": 0}
        self.assertEqual(self.call("POST", "/advisories", "F", bad)[0], 422)

    def test_yanks(self):
        self.rel("heron", "libz", "1.0", "2.0", "2.1")
        s, got = self.call("POST", "/yanks", "F", {"ecosystem": "heron", "package": "libz",
                                                   "version": "2.0.0", "day": 3})
        self.assertEqual((s, got), (200, {"yank": {"ecosystem": "heron", "package": "libz",
                                                   "version": "2.0", "day": 3}}))
        self.assertEqual(self.code(self.call("POST", "/yanks", "F", {
            "ecosystem": "heron", "package": "libz", "version": "2", "day": 3})),
            (409, "already_yanked"))
        self.assertEqual(self.code(self.call("POST", "/yanks", "F", {
            "ecosystem": "heron", "package": "libz", "version": "3.0", "day": 3})),
            (409, "unknown_release"))
        self.assertEqual(self.code(self.call("POST", "/yanks", "F", {
            "package": "libz", "version": "2.0", "day": 3})), (422, "validation_failed"))
        self.assertEqual(self.code(self.call("POST", "/yanks", "S", {
            "ecosystem": "heron", "package": "libz", "version": "2.1", "day": 3})),
            (403, "forbidden"))
        # a scan may still report a yanked release; a plan never moves to it
        self.assertEqual(self.scan("d3", 3, ("heron", "libz", "2.0"))[0], 200)
        self.scan("d3", 3, ("heron", "libz", "1.0"))
        self.call("POST", "/advisories", "F", {
            "advisory_id": "A", "ecosystem": "heron", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 50,
            "likelihood": 1, "day": 3})
        for mode in ("baseline", "default"):
            self.svc.planner_mode = mode
            day = 3 if mode == "baseline" else 4
            plan = self.call("POST", "/plans", "O", {"day": day, "slots": 3})[1]["plan"]
            self.assertEqual([(u["deployment_id"], u["version"]) for u in plan["upgrades"]],
                             [("d3", "2.1")], mode)

    def test_freezes(self):
        body = {"deployment_id": "d1", "from": 1, "until": 3, "day": 0}
        self.assertEqual(self.call("POST", "/freezes", "tt1", body),
                         (201, {"freeze": body}))
        self.assertEqual(self.code(self.call("POST", "/freezes", "tt2", body)),
                         (404, "not_found"))
        self.assertEqual(self.code(self.call("POST", "/freezes", "O", {**body,
                                                                       "deployment_id": "x"})),
                         (404, "not_found"))
        self.assertEqual(self.code(self.call("POST", "/freezes", "F", body)), (403, "forbidden"))
        for bad in ({**body, "from": 0, "day": 1}, {**body, "until": 0},
                    {**body, "from": "1"}, {**body, "x": 1}):
            self.assertEqual(self.call("POST", "/freezes", "O", bad)[0], 422, bad)
        # d3 is in its window every day: frozen on 7..7 it gets no upgrade that day
        self.rel("wren", "p", "1.0.0", "1.1.0")
        self.scan("d3", 0, ("wren", "p", "1.0.0"))
        self.call("POST", "/advisories", "F", {
            "advisory_id": "A", "ecosystem": "wren", "package": "p",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50,
            "likelihood": 1, "day": 0})
        self.assertEqual(self.call("POST", "/freezes", "O", {"deployment_id": "d3", "from": 7,
                                                            "until": 7, "day": 0})[0], 201)
        for mode in ("baseline", "default"):
            self.svc.planner_mode = mode
            self.assertEqual(planner.plan(self.svc.state, 7, 5, mode), [], mode)
            self.assertEqual(len(planner.plan(self.svc.state, 8, 5, mode)), 1, mode)
        plan = self.call("POST", "/plans", "O", {"day": 8, "slots": 5})[1]["plan"]
        self.assertEqual(len(plan["upgrades"]), 1)

    def test_slot_sharing(self):
        self.rel("crane", "libq", "1.0-1", "1.0-2")
        self.rel(None, "libp", "1.0.0", "1.0.1")
        self.call("POST", "/advisories", "F", {
            "advisory_id": "A", "ecosystem": "crane", "package": "libq",
            "ranges": [{"introduced": None, "fixed": "1.0-2"}], "severity": 50,
            "likelihood": 1, "day": 0})
        self.call("POST", "/advisories", "F", {
            "advisory_id": "B", "package": "libp",
            "ranges": [{"introduced": None, "fixed": "1.0.1"}], "severity": 50,
            "likelihood": 1, "day": 0})
        for d in ("d1", "d2", "d3"):
            self.scan(d, 0, ("crane", "libq", "1.0-1"), ("plain", "libp", "1.0.0"))
        for mode, day in (("baseline", 0), ("default", 7)):
            self.svc.planner_mode = mode
            ups = self.call("POST", "/plans", "O", {"day": day, "slots": 2})[1]["plan"][
                "upgrades"]
            crane = sorted(u["deployment_id"] for u in ups if u["ecosystem"] == "crane")
            plain = [u for u in ups if u["ecosystem"] == "plain"]
            self.assertEqual((crane, len(plain)), (["d1", "d2", "d3"], 1), mode)


class StageOneImport(Base):
    def test_stage1_export_imports_as_plain_and_replays(self):
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                                        "..", "stage-1"))
        import importlib
        s1 = importlib.import_module("exposure_service.core")
        # build a stage-1 log with a stage-1 shaped document (same seal key, stage-1 format)
        log = [{"k": "base", "reset": FLEET},
               {"k": "release", "package": "libz", "version": "1.0.0", "day": 0, "ok": True,
                "i": ["feed", "r1", "POST", "/releases", "h1", 201,
                      '{"release":{"package":"libz","version":"1.0.0","day":0}}']},
               {"k": "release", "package": "libz", "version": "1.2.0", "day": 0, "ok": True},
               {"k": "advisory", "advisory": {
                   "advisory_id": "A1", "package": "libz",
                   "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75,
                   "likelihood": 1, "published_day": 1, "exploited_day": None},
                "day": 1, "ok": True},
               {"k": "scan", "deployment_id": "d1", "packages": {"libz": "1.0.0"}, "day": 2,
                "ok": True}]
        del s1
        doc = {"format": core.STAGE1_FORMAT, "log": log, "seal": core.seal(log)}
        self.assertEqual(self.call("POST", "/_test/import", None, doc)[0], 204)
        e = self.call("GET", "/exposures", "O")[1]["exposures"][0]
        self.assertEqual((e["ecosystem"], e["package"], e["opened_day"]), ("plain", "libz", 2))
        r = self.svc.handle("POST", "/releases", {"Authorization": "Bearer F",
                                                  "Idempotency-Key": "r1"},
                            json.dumps({"package": "libz", "version": "1.0.0",
                                        "day": 0}).encode())
        # the stored hash "h1" differs from this body's, so this is a key reuse; the replay
        # itself is checked with the original body hash below
        self.assertEqual(r.status, 409)
        self.assertEqual(self.svc.state.idem[("feed", "r1")][3:],
                         (201, '{"release":{"package":"libz","version":"1.0.0","day":0}}'))
        self.assertEqual(self.call("POST", "/releases", "F", {
            "package": "libz", "version": "1.0.0", "day": 2})[0], 409)
        tampered = dict(doc, log=log[:-1])
        self.assertEqual(self.call("POST", "/_test/import", None, tampered)[0], 422)


class PlannerEquivalence(Base):
    """The fast planners agree with their literal references on a random four-ecosystem
    history with yanks, freezes and overdue exposures."""

    def test_random_history(self):
        rng = random.Random(11)
        vers = {"plain": [f"1.{i}.0" for i in range(6)],
                "wren": ["1.0.0-rc.1", "1.0.0", "1.1.0-alpha", "1.1.0", "2.0.0", "2.1.0"],
                "heron": ["1.0", "1.1.dev0", "1.1", "1.1.post1", "2.0", "1!0.1"],
                "crane": ["1.0~rc1-1", "1.0-1", "1.0-2", "1.1-1", "2.0-1", "1:0.1-1"]}
        pkgs = [(e, n) for e in vers for n in ("p", "q")]
        for e, n in pkgs:
            for v in vers[e]:
                self.call("POST", "/releases", "F", {"ecosystem": e, "package": n,
                                                     "version": v, "day": 0})
        for i in range(16):
            e, n = rng.choice(pkgs)
            lo = rng.randrange(5)
            self.call("POST", "/advisories", "F", {
                "advisory_id": f"A{i}", "ecosystem": e, "package": n,
                "ranges": [{"introduced": vers[e][lo],
                            "fixed": vers[e][rng.randrange(lo + 1, 6)]}],
                "severity": rng.choice((10, 45, 75, 95)), "likelihood": 300, "day": 0})
        for day in range(1, 50):
            for _ in range(3):
                d = rng.choice(("d1", "d2", "d3"))
                run = [{"ecosystem": e, "package": n, "version": rng.choice(vers[e][:4])}
                       for e, n in pkgs if rng.random() < 0.6]
                self.assertEqual(self.call("POST", f"/deployments/{d}/scans", "S",
                                           {"day": day, "packages": run})[0], 200)
            if rng.random() < 0.15:
                e, n = rng.choice(pkgs)
                self.call("POST", "/yanks", "F", {"ecosystem": e, "package": n,
                                                  "version": rng.choice(vers[e]), "day": day})
            if rng.random() < 0.2:
                self.call("POST", "/freezes", "O", {"deployment_id": rng.choice(("d1", "d2")),
                                                    "from": day, "until": day + 2, "day": day})
            if rng.random() < 0.2:
                self.call("POST", f"/advisories/A{rng.randrange(16)}/exploited", "F",
                          {"day": day})
            st = self.svc.state
            for slots in (0, 1, 2, 3, 50):
                self.assertEqual(planner.baseline(st, day, slots),
                                 planner.baseline(st, day, slots, memo=False), (day, slots))
                self.assertEqual(planner.better(st, day, slots),
                                 planner.better(st, day, slots, share=False), (day, slots))


class Dashboard(Base):
    def test_page(self):
        r = self.svc.handle("GET", "/dashboard", {}, b"")
        self.assertEqual((r.status, r.content_type.split(";")[0]), (200, "text/html"))
        for tid in ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
                    "exposures-ecosystem", "summary-", "exposure-", '"exposures"'):
            self.assertIn(tid, r.text)
        self.assertNotIn("http://", r.text.replace("http://www.w3.org", ""))
        self.assertNotIn("https://", r.text)


if __name__ == "__main__":
    unittest.main()
