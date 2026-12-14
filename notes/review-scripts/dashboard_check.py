"""Stage-2 dashboard check in headless Chromium (Playwright). Spec: stage-2.md "Dashboard".

Usage: python dashboard_check.py --base http://127.0.0.1:8202
Seeds the service through the API (reset!), then drives /dashboard and compares with the API.
Checks: nothing visible before open; wrong/non-ops token -> dashboard-error, no fleet;
summary fields; first 50 exposures in API order with package/version/due/state;
each ecosystem filter; refresh keeps token + filter and shows new data; no request to another host.
"""
import argparse
import sys
import time
import uuid
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright

from common import FEED, OPS, SCAN, T1, call

RES = []


def check(name, ok, detail=""):
    RES.append(ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  :: " + str(detail)[:500]))


def seed(base):
    deps = [{"deployment_id": f"d{i:02d}", "team_id": "t1", "criticality": 1 + i % 5, "windows": [0]} for i in range(40)]
    body = {"teams": [{"team_id": "t1", "token": T1}], "deployments": deps,
            "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
    assert call(base, "POST", "/_test/reset", body)[0] == 204

    def post(path, b, tok):
        r = call(base, "POST", path, b, tok, str(uuid.uuid4()))
        assert r[0] in (200, 201), (path, b, r)
    vers = {"plain": ("1.0.0", "2.0.0"), "wren": ("1.0.0-rc.1", "1.0.0"), "heron": ("1.0", "1.0.post1"), "crane": ("1:1.0~a-1", "1:1.0-2")}
    for eco, (old, new) in vers.items():
        for v in (old, new):
            post("/releases", {"ecosystem": eco, "package": "libz", "version": v, "day": 0}, FEED)
    # plain: 2 advisories x 40 deployments = 80 exposures (> 50); others: 1 advisory each
    for n, sev in ((1, 95), (2, 30)):
        post("/advisories", {"ecosystem": "plain", "advisory_id": f"P{n}", "package": "libz",
                             "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": sev, "likelihood": 5, "day": 0}, FEED)
    for eco in ("wren", "heron", "crane"):
        post("/advisories", {"ecosystem": eco, "advisory_id": f"{eco[0].upper()}1", "package": "libz",
                             "ranges": [{"introduced": None, "fixed": vers[eco][1]}], "severity": 50, "likelihood": 5, "day": 0}, FEED)
    for i in range(40):
        pk = [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
        if i % 4 == 1:
            pk.append({"ecosystem": "wren", "package": "libz", "version": "1.0.0-rc.1"})
        if i % 4 == 2:
            pk.append({"ecosystem": "heron", "package": "libz", "version": "1.0"})
        if i % 4 == 3:
            pk.append({"ecosystem": "crane", "package": "libz", "version": "1:1.0~a-1"})
        post(f"/deployments/d{i:02d}/scans", {"day": 1, "packages": pk}, SCAN)
    post("/advisories/P2/exploited", {"day": 2}, FEED)
    post("/releases", {"ecosystem": "plain", "package": "tick", "version": "1.0.0", "day": 10}, FEED)  # P1 fix_by 8 -> overdue


def api_rows(base, eco):
    q = "/exposures?limit=50" + (f"&ecosystem={eco}" if eco else "")
    r = call(base, "GET", q, token=OPS)
    assert r[0] == 200, r
    return r[1]["exposures"]


def want_state(e):
    return "exploited" if e["exploited"] else ("overdue" if e["overdue"] else "open")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8202")
    a = ap.parse_args()
    base = a.base
    host = urlparse(base).netloc
    seed(base)
    foreign = []
    with sync_playwright() as p:
        br = p.chromium.launch()
        pg = br.new_page()
        pg.on("request", lambda rq: foreign.append(rq.url) if urlparse(rq.url).netloc not in (host, "") and not rq.url.startswith("data:") and not rq.url.startswith("blob:") else None)
        resp = pg.goto(base + "/dashboard")
        check("DB01 GET /dashboard 200 (no token)", resp.status == 200, resp.status)
        pg.wait_for_timeout(500)
        T = lambda t: pg.locator(f'[data-testid="{t}"]')

        def fleet_visible():
            vis = []
            for t in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
                if T(t).count() and T(t).first.is_visible():
                    vis.append(t)
            rows = pg.locator('[data-testid^="exposure-"]')
            for i in range(rows.count()):
                if rows.nth(i).is_visible():
                    vis.append(rows.nth(i).get_attribute("data-testid"))
                    break
            return vis

        def err_visible():
            return T("dashboard-error").count() > 0 and T("dashboard-error").first.is_visible()

        for t in ("dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem"):
            check(f"DB02 element {t} present", T(t).count() == 1, T(t).count())
        check("DB03 before open: no summary/exposure visible", fleet_visible() == [], fleet_visible())
        check("DB04 before open: dashboard-error absent or hidden", not err_visible())
        opts = pg.eval_on_selector('[data-testid="exposures-ecosystem"]', "s => s.tagName + '|' + Array.from(s.options).map(o => o.value).join(',')")
        check("DB05 select with 5 options '', plain, wren, heron, crane", opts.split("|")[0] == "SELECT" and sorted(opts.split("|")[1].split(",")) == sorted(["", "plain", "wren", "heron", "crane"]), opts)

        for bad in ("not-a-token", FEED, T1):
            T("dashboard-token").fill(bad)
            T("dashboard-open").click()
            pg.wait_for_timeout(1500)
            txt = T("dashboard-error").first.inner_text().strip() if err_visible() else ""
            check(f"DB06 token {bad!r}: dashboard-error visible with message", err_visible() and txt != "", txt)
            check(f"DB07 token {bad!r}: no part of fleet shown", fleet_visible() == [], fleet_visible())

        T("dashboard-token").fill(OPS)
        T("dashboard-open").click()
        pg.wait_for_timeout(1500)
        check("DB08 ops token: error hidden", not err_visible())
        check("DB08b exposures container present after open", T("exposures").count() == 1, T("exposures").count())
        s = call(base, "GET", "/summary", token=OPS)[1]
        for t, k in (("summary-day", "day"), ("summary-open-exposures", "open_exposures"), ("summary-overdue", "overdue"),
                     ("summary-exploited-open", "exploited_open"), ("summary-risk", "risk")):
            got = T(t).first.inner_text().strip() if T(t).count() else None
            check(f"DB09 {t} == {s[k]}", got == str(s[k]) and T(t).first.is_visible(), got)

        def rows_match(eco, label):
            want = api_rows(base, eco)
            kids = pg.eval_on_selector('[data-testid="exposures"]', "c => Array.from(c.children).filter(x => x.offsetParent !== null || getComputedStyle(x).display !== 'none').map(x => x.getAttribute('data-testid'))")
            ids = [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in want]
            check(f"DB10 {label}: {len(want)} rows (<=50) in API order", kids == ids, (kids[:5], ids[:5], len(kids), len(ids)))
            bad = []
            for e in want:
                rid = f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                vals = {suf: (T(f"{rid}-{suf}").first.inner_text().strip() if T(f"{rid}-{suf}").count() else None)
                        for suf in ("package", "version", "due", "state")}
                exp = {"package": f"{e['ecosystem']} {e['package']}", "version": e["version"], "due": str(e["fix_by"]), "state": want_state(e)}
                if vals != exp:
                    bad.append((rid, vals, exp))
            check(f"DB11 {label}: row package/version/due/state", not bad, bad[:3])
            return want

        w = rows_match("", "all ecosystems")
        check("DB12 seed gives >50 so cap is exercised", len(call(base, "GET", "/exposures?limit=500", token=OPS)[1]["exposures"]) > 50)
        check("DB13 states covered (exploited, overdue)", {"exploited", "overdue"} <= {want_state(e) for e in w}, {want_state(e) for e in w})
        for eco in ("plain", "wren", "heron", "crane", ""):
            pg.select_option('[data-testid="exposures-ecosystem"]', eco)
            pg.wait_for_timeout(1200)
            rows_match(eco, f"filter {eco or 'all'}")
        # refresh keeps token + filter and shows new data
        pg.select_option('[data-testid="exposures-ecosystem"]', "heron")
        pg.wait_for_timeout(1200)
        r = call(base, "POST", "/deployments/d02/scans", {"day": 11, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]}, SCAN, str(uuid.uuid4()))
        assert r[0] == 200, r
        r = call(base, "POST", "/deployments/d06/scans", {"day": 12, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0.post1"}]}, SCAN, str(uuid.uuid4()))
        assert r[0] == 200, r
        T("dashboard-refresh").click()
        pg.wait_for_timeout(1500)
        check("DB14 refresh keeps token", T("dashboard-token").input_value() == OPS, T("dashboard-token").input_value())
        check("DB15 refresh keeps filter", pg.eval_on_selector('[data-testid="exposures-ecosystem"]', "s => s.value") == "heron")
        rows_match("heron", "after refresh (heron)")
        s = call(base, "GET", "/summary", token=OPS)[1]
        got = T("summary-day").first.inner_text().strip()
        check("DB16 refresh shows new summary day", got == str(s["day"]) == "12", (got, s["day"]))
        # wrong token after success: fleet must disappear
        T("dashboard-token").fill("wrong")
        T("dashboard-open").click()
        pg.wait_for_timeout(1500)
        check("DB17 wrong token after success: error visible and fleet hidden", err_visible() and fleet_visible() == [], fleet_visible())
        br.close()
    check("DB18 nothing loaded from other hosts", not foreign, foreign[:5])
    print(f"DASHBOARD: {sum(RES)}/{len(RES)} passed")
    return 0 if all(RES) else 1


if __name__ == "__main__":
    sys.exit(main())
