"""In-process tests of the stage-1 service (no network, no port)."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from exposure_service.core import Service  # noqa: E402

FLEET = {
    "teams": [{"team_id": "t1", "token": "tt1"}, {"team_id": "t2", "token": "tt2"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ],
    "feed_token": "F", "scanner_token": "S", "ops_token": "O",
}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.svc = Service(self.tmp.name)
        self.n = 0
        self.assertEqual(self.call("POST", "/_test/reset", None, FLEET)[0], 204)

    def tearDown(self):
        self.svc.close()
        self.tmp.cleanup()

    def call(self, method, path, token, body=None, key="auto", raw=None):
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if method == "POST" and key is not None and not path.startswith("/_test"):
            if key == "auto":
                self.n += 1
                key = f"k{self.n}"
            headers["Idempotency-Key"] = key
        data = raw if raw is not None else (b"" if body is None else json.dumps(body).encode())
        r = self.svc.handle(method, path, headers, data)
        return r.status, (json.loads(r.text) if r.text else None)

    def code(self, res):
        return res[0], (res[1] or {}).get("error", {}).get("code")

    def restart(self):
        self.svc.close()
        self.svc = Service(self.tmp.name)

    def libz(self):
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            self.assertEqual(self.call("POST", "/releases", "F",
                                       {"package": "libz", "version": v, "day": 0})[0], 201)
        a1 = {"advisory_id": "A1", "package": "libz",
              "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
              "severity": 75, "likelihood": 100, "day": 0}
        self.assertEqual(self.call("POST", "/advisories", "F", a1)[0], 201)
        self.assertEqual(self.call("POST", "/deployments/d1/scans", "S",
                                   {"day": 0, "packages": [{"package": "libz",
                                                            "version": "1.0.0"}]})[0], 200)


class Basics(Base):
    def test_health(self):
        self.assertEqual(self.call("GET", "/health", None)[0], 200)

    def test_scan_opens_exposure_and_plan(self):
        self.libz()
        s, body = self.call("GET", "/exposures", "O")
        self.assertEqual(body["exposures"], [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "version": "1.0.0", "via": ["libz"],
            "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False,
            "accepted_until": None}])
        s, plan = self.call("POST", "/plans", "O", {"day": 0, "slots": 3})
        self.assertEqual(s, 201)
        self.assertEqual(plan["plan"]["upgrades"],
                         [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                           "version": "1.2.0"}])
        self.assertEqual(self.code(self.call("POST", "/plans", "O", {"day": 0, "slots": 3})),
                         (409, "already_planned"))

    def test_version_still_exposed_keeps_opened_day(self):
        self.libz()
        self.call("POST", "/deployments/d1/scans", "S",
                  {"day": 2, "packages": [{"package": "libz", "version": "1.1.0"}]})
        e = self.call("GET", "/exposures", "O")[1]["exposures"][0]
        self.assertEqual((e["version"], e["opened_day"]), ("1.1.0", 0))

    def test_advisory_publication_opens(self):
        self.call("POST", "/releases", "F", {"package": "libz", "version": "1.0.0", "day": 1})
        self.call("POST", "/deployments/d2/scans", "S",
                  {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]})
        self.call("POST", "/advisories", "F", {
            "advisory_id": "B", "package": "libz", "ranges": [{"introduced": None,
                                                              "fixed": None}],
            "severity": 95, "likelihood": 0, "day": 4})
        e = self.call("GET", "/exposures", "O")[1]["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"]), (4, 11))
        s = self.call("GET", "/summary", "O")[1]
        self.assertEqual(s["risk"], 5 * 95)
        self.call("POST", "/advisories/B/exploited", "F", {"day": 12})
        s = self.call("GET", "/summary", "O")[1]
        self.assertEqual((s["risk"], s["overdue"], s["exploited_open"]), (5 * 95 * 50, 1, 1))

    def test_fix_by_bands(self):
        self.call("POST", "/releases", "F", {"package": "p", "version": "1.0.0", "day": 0})
        self.call("POST", "/deployments/d1/scans", "S",
                  {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]})
        for i, (sev, delta) in enumerate([(90, 7), (89, 30), (70, 30), (69, 90), (40, 90),
                                          (39, 180), (0, 180), (100, 7)]):
            self.call("POST", "/advisories", "F", {
                "advisory_id": f"X{i}", "package": "p",
                "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                "severity": sev, "likelihood": 0, "day": 0})
            got = self.call("GET", "/exposures", "O", None)[1]["exposures"]
            self.assertEqual([e["fix_by"] for e in got if e["advisory_id"] == f"X{i}"], [delta])


class Validation(Base):
    def test_versions(self):
        for v in ("1.2", "01.0.0", "1.0.0.0", "1.0.0 ", "a.b.c", "1234567890.0.0", "-1.0.0",
                  "ďĽ‘.0.0", "1.0.0\n"):
            self.assertEqual(self.code(self.call("POST", "/releases", "F",
                                                 {"package": "libz", "version": v, "day": 0})),
                             (422, "validation_failed"), v)
        self.assertEqual(self.call("POST", "/releases", "F",
                                   {"package": "libz", "version": "0.0.0", "day": 0})[0], 201)
        self.assertEqual(self.call("POST", "/releases", "F",
                                   {"package": "libz", "version": "999999999.0.10",
                                    "day": 0})[0], 201)

    def test_unknown_field_and_types(self):
        for body in ({"package": "libz", "version": "1.0.0", "day": 0, "x": 1},
                     {"package": "libz", "version": "1.0.0", "day": True},
                     {"package": "libz", "version": "1.0.0", "day": 1.0},
                     {"package": "libz", "version": "1.0.0", "day": -1},
                     {"package": "Libz", "version": "1.0.0", "day": 0},
                     {"package": "libz", "version": "1.0.0"}):
            self.assertEqual(self.code(self.call("POST", "/releases", "F", body)),
                             (422, "validation_failed"), body)
        self.assertEqual(self.code(self.call("POST", "/releases", "F", raw=b"{nope")),
                         (422, "validation_failed"))

    def test_range_rules(self):
        base = {"advisory_id": "A", "package": "p", "severity": 1, "likelihood": 1, "day": 0}
        for ranges in ([], [{"introduced": "2.0.0", "fixed": "1.0.0"}],
                       [{"introduced": "1.0.0", "fixed": "1.0.0"}], [{"introduced": None}],
                       [{"introduced": None, "fixed": None, "x": 1}],
                       [{"introduced": None, "fixed": None}] * 11):
            self.assertEqual(self.call("POST", "/advisories", "F",
                                       {**base, "ranges": ranges})[0], 422, ranges)

    def test_check_order(self):
        # no token beats everything
        self.assertEqual(self.code(self.call("POST", "/deployments/zz/scans", None, {})),
                         (401, "unauthenticated"))
        # forbidden beats unknown path id
        self.assertEqual(self.code(self.call("POST", "/deployments/zz/scans", "F", {})),
                         (403, "forbidden"))
        # unknown path id beats bad body and missing key
        self.assertEqual(self.code(self.call("POST", "/deployments/zz/scans", "S", {},
                                             key=None)), (404, "not_found"))
        # bad body beats stale
        self.call("POST", "/releases", "F", {"package": "p", "version": "1.0.0", "day": 5})
        self.assertEqual(self.code(self.call("POST", "/releases", "F",
                                             {"package": "p", "version": "x", "day": 1})),
                         (422, "validation_failed"))
        # stale beats state
        self.assertEqual(self.code(self.call("POST", "/releases", "F",
                                             {"package": "p", "version": "1.0.0", "day": 1})),
                         (409, "stale_time"))
        self.assertEqual(self.code(self.call("POST", "/releases", "F",
                                             {"package": "p", "version": "1.0.0", "day": 5})),
                         (409, "already_released"))

    def test_missing_key(self):
        self.assertEqual(self.code(self.call("POST", "/releases", "F",
                                             {"package": "p", "version": "1.0.0", "day": 0},
                                             key=None)), (422, "validation_failed"))
        self.assertEqual(self.code(self.call("POST", "/releases", "F",
                                             {"package": "p", "version": "1.0.0", "day": 0},
                                             key="x" * 201)), (422, "validation_failed"))

    def test_team_visibility(self):
        self.assertEqual(self.call("GET", "/deployments/d1", "tt1")[0], 200)
        self.assertEqual(self.code(self.call("GET", "/deployments/d1", "tt2")),
                         (404, "not_found"))
        self.assertEqual(self.code(self.call("GET", "/deployments/d1", "S")), (403, "forbidden"))
        self.assertEqual(self.code(self.call("GET", "/summary", "tt1")), (403, "forbidden"))
        self.assertEqual(self.code(self.call("GET", "/exposures?deployment_id=d1", "tt2")),
                         (404, "not_found"))


class Tokens(Base):
    def test_rotation(self):
        self.assertEqual(self.call("POST", "/tokens", "O",
                                   {"role": "feed", "token": "F2", "day": 0}),
                         (200, {"token": {"role": "feed", "day": 0}}))
        self.assertEqual(self.code(self.call("POST", "/releases", "F",
                                             {"package": "p", "version": "1.0.0", "day": 0})),
                         (401, "unauthenticated"))
        self.assertEqual(self.call("POST", "/releases", "F2",
                                   {"package": "p", "version": "1.0.0", "day": 0})[0], 201)
        self.assertEqual(self.call("POST", "/tokens", "O",
                                   {"team_id": "t1", "token": "T1b", "day": 0}),
                         (200, {"token": {"team_id": "t1", "day": 0}}))
        for token in ("F", "tt2", "T1b", "O"):
            self.assertEqual(self.code(self.call("POST", "/tokens", "O",
                                                 {"role": "scanner", "token": token,
                                                  "day": 0})), (409, "token_taken"))
        self.assertEqual(self.code(self.call("POST", "/tokens", "O",
                                             {"team_id": "nope", "token": "q", "day": 0})),
                         (404, "not_found"))
        for body in ({"role": "ops", "token": "q", "day": 0},
                     {"role": "feed", "team_id": "t1", "token": "q", "day": 0},
                     {"token": "q", "day": 0}):
            self.assertEqual(self.call("POST", "/tokens", "O", body)[0], 422, body)

    def test_keys_follow_caller_across_rotation(self):
        body = {"package": "p", "version": "1.0.0", "day": 0}
        first = self.call("POST", "/releases", "F", body, key="K")
        self.call("POST", "/tokens", "O", {"role": "feed", "token": "F2", "day": 0})
        self.assertEqual(self.call("POST", "/releases", "F2", body, key="K"), first)
        # another caller may use the same key
        self.assertEqual(self.call("POST", "/plans", "O", {"day": 0, "slots": 0}, key="K")[0],
                         201)


class Idempotency(Base):
    def test_replay_and_reuse(self):
        body = {"package": "p", "version": "1.0.0", "day": 0}
        first = self.call("POST", "/releases", "F", body, key="K")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.call("POST", "/releases", "F", body, key="K"), first)
        self.assertEqual(self.code(self.call("POST", "/releases", "F",
                                             {**body, "version": "1.0.1"}, key="K")),
                         (409, "idempotency_key_reuse"))
        self.assertEqual(self.code(self.call("POST", "/advisories", "F", {
            "advisory_id": "A", "package": "p", "ranges": [{"introduced": None,
                                                           "fixed": None}],
            "severity": 1, "likelihood": 1, "day": 0}, key="K")), (409, "idempotency_key_reuse"))

    def test_refusal_replays_and_retry_beats_stale(self):
        body = {"package": "p", "version": "1.0.0", "day": 0}
        self.call("POST", "/releases", "F", body)
        refused = self.call("POST", "/releases", "F", body, key="R")
        self.assertEqual(self.code(refused), (409, "already_released"))
        first = self.call("POST", "/releases", "F", {**body, "version": "1.0.1"}, key="E")
        self.call("POST", "/releases", "F", {**body, "version": "2.0.0", "day": 9})
        self.assertEqual(self.call("POST", "/releases", "F", body, key="R"), refused)
        self.assertEqual(self.call("POST", "/releases", "F", {**body, "version": "1.0.1"},
                                   key="E"), first)

    def test_plan_replay_survives_restart(self):
        self.libz()
        first = self.call("POST", "/plans", "O", {"day": 0, "slots": 2}, key="P")
        self.restart()
        self.assertEqual(self.call("POST", "/plans", "O", {"day": 0, "slots": 2}, key="P"),
                         first)
        self.assertEqual(self.call("GET", "/summary", "O")[1]["open_exposures"], 1)
        self.assertEqual(self.code(self.call("POST", "/releases", "F",
                                             {"package": "x", "version": "1.0.0", "day": 0})),
                         (201, None))

    def test_day_kept_across_restart(self):
        self.call("POST", "/releases", "F", {"package": "p", "version": "1.0.0", "day": 7})
        self.restart()
        self.assertEqual(self.code(self.call("POST", "/releases", "F",
                                             {"package": "p", "version": "1.0.1", "day": 6})),
                         (409, "stale_time"))
        self.assertEqual(self.call("GET", "/summary", "O")[1]["day"], 7)


class Paging(Base):
    def test_limit_after(self):
        self.call("POST", "/releases", "F", {"package": "p", "version": "1.0.0", "day": 0})
        for d in ("d1", "d2", "d3"):
            self.call("POST", f"/deployments/{d}/scans", "S",
                      {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]})
        for a in ("A2", "A10", "B"):
            self.call("POST", "/advisories", "F", {
                "advisory_id": a, "package": "p", "ranges": [{"introduced": None,
                                                             "fixed": None}],
                "severity": 1, "likelihood": 1, "day": 0})
        s, page = self.call("GET", "/exposures?limit=4", "O")
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]],
                         [("d1", "A10"), ("d1", "A2"), ("d1", "B"), ("d2", "A10")])
        self.assertTrue(page["has_more"])
        s, page = self.call("GET", "/exposures?limit=500&after=d2/A10", "O")
        self.assertEqual(len(page["exposures"]), 5)
        self.assertFalse(page["has_more"])
        s, page = self.call("GET", "/exposures?after=d1/Zzz", "tt1")
        self.assertEqual([e["deployment_id"] for e in page["exposures"]], ["d3"] * 3)
        for q in ("limit=0", "limit=501", "limit=x", "limit=", "after=d1", "after=a/b/c",
                  "after=/x"):
            self.assertEqual(self.call("GET", f"/exposures?{q}", "O")[0], 422, q)
        self.assertEqual(self.call("GET", "/exposures?deployment_id=nope", "O")[0], 404)
        s, page = self.call("GET", "/exposures?deployment_id=d2", "O")
        self.assertEqual(len(page["exposures"]), 3)


class Transfer(Base):
    def test_export_import_and_foreign(self):
        self.libz()
        self.call("POST", "/plans", "O", {"day": 0, "slots": 1}, key="P")
        doc = self.call("GET", "/_test/export", None)[1]
        before = self.call("GET", "/exposures", "O")
        self.call("POST", "/_test/reset", None, FLEET)
        self.assertEqual(self.call("POST", "/_test/import", None, doc)[0], 204)
        self.assertEqual(self.call("GET", "/exposures", "O"), before)
        self.assertEqual(self.code(self.call("POST", "/plans", "O", {"day": 0, "slots": 1},
                                             key="P")), (201, None))
        forged = json.loads(json.dumps(doc))
        forged["log"][1]["version"] = "9.9.9"
        snap = self.call("GET", "/_test/export", None)[1]
        for bad in (forged, {"teams": []}, [], {"format": doc["format"]}):
            self.assertEqual(self.call("POST", "/_test/import", None, bad)[0], 422)
        self.assertEqual(self.call("GET", "/_test/export", None)[1], snap)

    def test_reset_invalid_changes_nothing(self):
        self.libz()
        for bad in ({**FLEET, "x": 1}, {**FLEET, "ops_token": "F"},
                    {**FLEET, "deployments": [{**FLEET["deployments"][0], "team_id": "zz"}]},
                    {**FLEET, "deployments": [{**FLEET["deployments"][0], "windows": []}]},
                    {**FLEET, "deployments": [{**FLEET["deployments"][0], "criticality": 6}]}):
            self.assertEqual(self.call("POST", "/_test/reset", None, bad)[0], 422)
        self.assertEqual(self.call("GET", "/summary", "O")[1]["open_exposures"], 1)


class Planning(Base):
    def setUp(self):
        super().setUp()
        self.svc.planner_mode = "baseline"

    def test_window_and_ranking(self):
        for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
            self.call("POST", "/releases", "F", {"package": "p", "version": v, "day": 0})
        for d in ("d1", "d2", "d3"):
            self.call("POST", f"/deployments/{d}/scans", "S",
                      {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]})
        self.call("POST", "/advisories", "F", {
            "advisory_id": "A", "package": "p",
            "ranges": [{"introduced": None, "fixed": "1.1.0"},
                       {"introduced": "1.2.0", "fixed": "1.3.0"}],
            "severity": 50, "likelihood": 1, "day": 1})
        # day 1: only d3 is in its window
        plan = self.call("POST", "/plans", "O", {"day": 1, "slots": 5})[1]["plan"]
        self.assertEqual(plan["upgrades"], [{"deployment_id": "d3", "ecosystem": "plain", "package": "p",
                                             "version": "1.1.0"}])
        # day 7: d2 (crit 5) before d1 (3) before d3 (1); slots=2
        plan = self.call("POST", "/plans", "O", {"day": 7, "slots": 2})[1]["plan"]
        self.assertEqual([u["deployment_id"] for u in plan["upgrades"]], ["d2", "d1"])


class BetterPlanning(Base):
    def setUp(self):
        super().setUp()
        for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
            self.call("POST", "/releases", "F", {"package": "p", "version": v, "day": 0})
            self.call("POST", "/releases", "F", {"package": "q", "version": v, "day": 0})
        for d in ("d1", "d2", "d3"):
            self.call("POST", f"/deployments/{d}/scans", "S",
                      {"day": 0, "packages": [{"package": "p", "version": "1.0.0"},
                                              {"package": "q", "version": "1.0.0"}]})

    def adv(self, aid, pkg, intro, fixed, sev, day=0):
        self.assertEqual(self.call("POST", "/advisories", "F", {
            "advisory_id": aid, "package": pkg, "ranges": [{"introduced": intro,
                                                           "fixed": fixed}],
            "severity": sev, "likelihood": 1, "day": day})[0], 201)

    def test_one_upgrade_closes_every_advisory_of_the_pair(self):
        self.adv("A", "p", None, "1.1.0", 60)
        self.adv("B", "p", "1.0.0", "1.2.0", 50)
        self.adv("C", "q", None, "1.1.0", 80)
        # d3 alone is in its window on day 1; one slot: p carries 60+50 > q's 80
        plan = self.call("POST", "/plans", "O", {"day": 1, "slots": 1})[1]["plan"]
        self.assertEqual(plan["upgrades"], [{"deployment_id": "d3", "ecosystem": "plain", "package": "p",
                                             "version": "2.0.0"}])

    def test_target_avoids_opening_another_advisory(self):
        self.adv("A", "p", None, "1.1.0", 60)
        self.adv("X", "p", "2.0.0", None, 90)
        plan = self.call("POST", "/plans", "O", {"day": 1, "slots": 1})[1]["plan"]
        self.assertEqual(plan["upgrades"], [{"deployment_id": "d3", "ecosystem": "plain", "package": "p",
                                             "version": "1.2.0"}])

    def test_rule_4_fills_slots_while_anything_closes(self):
        self.adv("A", "p", None, "1.1.0", 1)
        self.adv("X", "p", "1.1.0", None, 100)     # every closer of A opens X
        self.adv("C", "q", None, "1.1.0", 5)
        plan = self.call("POST", "/plans", "O", {"day": 0, "slots": 10})[1]["plan"]
        self.assertEqual(len(plan["upgrades"]), 6)
        self.assertEqual(len({(u["deployment_id"], u["package"]) for u in plan["upgrades"]}), 6)
        plan = self.call("POST", "/plans", "O", {"day": 7, "slots": 2})[1]["plan"]
        self.assertEqual(len(plan["upgrades"]), 2)
class Indexes(Base):
    """The incremental summary and per-deployment listing agree with a brute-force count."""

    def test_random_history(self):
        import random
        rng = random.Random(7)
        vers = [f"1.{i}.0" for i in range(6)]
        for pkg in ("p", "q"):
            for v in vers:
                self.call("POST", "/releases", "F", {"package": pkg, "version": v, "day": 0})
        for i in range(12):
            lo = rng.randrange(5)
            self.call("POST", "/advisories", "F", {
                "advisory_id": f"A{i}", "package": rng.choice("pq"),
                "ranges": [{"introduced": vers[lo], "fixed": vers[rng.randrange(lo + 1, 6)]}],
                "severity": rng.choice((10, 45, 75, 95)), "likelihood": 1, "day": 0})
        for day in range(1, 60):
            for _ in range(3):
                d = rng.choice(("d1", "d2", "d3"))
                pk = [{"package": x, "version": rng.choice(vers)}
                      for x in ("p", "q") if rng.random() < 0.8]
                self.assertEqual(self.call("POST", f"/deployments/{d}/scans", "S",
                                           {"day": day, "packages": pk})[0], 200)
            if rng.random() < 0.2:
                self.call("POST", f"/advisories/A{rng.randrange(12)}/exploited", "F",
                          {"day": day})
            if rng.random() < 0.2:
                self.call("POST", f"/deployments/{rng.choice(('d1', 'd2', 'd3'))}/changes",
                          "O", {"day": day, "criticality": rng.randint(1, 5)})
            st = self.svc.state
            want_risk = sum(st.weight(k, st.day) for k in st.exposures)
            got = self.call("GET", "/summary", "O")[1]
            self.assertEqual(got["risk"], want_risk)
            self.assertEqual(got["open_exposures"], len(st.exposures))
            self.assertEqual(got["overdue"],
                             sum(1 for e in st.exposures.values() if st.day > e["fix_by"]))
            rows, after = [], None
            while True:
                q = "/exposures?limit=2" + (f"&after={after}" if after else "")
                page = self.call("GET", q, "O")[1]
                rows += [(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]]
                if not page["has_more"]:
                    break
                after = "/".join(rows[-1])
            self.assertEqual(rows, sorted(st.exposures))
            team = [(e["deployment_id"], e["advisory_id"])
                    for e in self.call("GET", "/exposures?limit=500", "tt1")[1]["exposures"]]
            self.assertEqual(team, sorted(k for k in st.exposures if k[0] in ("d1", "d3")))
            if day % 3 == 0:
                from exposure_service import planner
                for slots in (1, 2, 4, 100):
                    self.assertEqual(planner.baseline(st, day, slots),
                                     planner.baseline(st, day, slots, memo=False), (day, slots))
                    self.assertEqual(planner.better(st, day, slots),
                                     planner.better(st, day, slots, share=False), (day, slots))
        self.restart()
        self.assertEqual(self.call("GET", "/summary", "O")[1], got)


if __name__ == "__main__":
    unittest.main()
