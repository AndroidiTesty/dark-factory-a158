#!/usr/bin/env python3
"""Stage-2 dashboard probes (spec section "Dashboard"), with Playwright and Chromium.

Usage (Playwright must be importable, e.g. C:\\a158b\\.venv):
  python dashboard.py http://127.0.0.1:8203 [-q] [--headed]

Seeds the service through the API (POST /_test/reset first), then drives GET /dashboard.
Exit code 0 only when every check passed.
"""
import argparse
import importlib.util
import os
import sys
import urllib.parse

from playwright.sync_api import sync_playwright

_here = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("s2probes", os.path.join(_here, "probes.py"))
s2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(s2)
s1 = s2.s1
Check, RESULTS, get, post, OPS, T1, FEED = s1.Check, s1.RESULTS, s1.get, s1.post, s1.OPS, s1.T1, s1.FEED

SUMMARY_IDS = {"summary-day": "day", "summary-open-exposures": "open_exposures", "summary-overdue": "overdue",
               "summary-exploited-open": "exploited_open", "summary-risk": "risk"}


def seed():
    """60 deployments; heron, crane and plain exposures; exploited, overdue and open states."""
    deps = [{"deployment_id": "d%02d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": [0]}
            for i in range(60)]
    s1.reset(s1.fixture(deployments=deps))
    s2.rel("heron", "libz", "1.0")
    s2.rel("crane", "libc", "1.0-1")
    s2.rel(None, "libp", "1.0.0")
    s2.adv("H1", "heron", "libz", [s1.rng(None, None)], severity=95)          # fix_by 7
    s2.adv("C1", "crane", "libc", [s1.rng(None, None)], severity=10)          # fix_by 180
    s2.adv("P1", None, "libp", [s1.rng(None, None)], severity=50)             # fix_by 90
    for i in range(60):
        pk = [("heron", "libz", "1.0")] if i < 40 else []
        if i % 3 == 0:
            pk.append(("crane", "libc", "1.0-01"))
        if i >= 55:
            pk.append(("plain", "libp", "1.0.0"))
        s2.scan("d%02d" % i, pk)
    post(FEED, "/advisories/C1/exploited", {"day": 8})                        # day 8: H1 overdue, C1 exploited


def expected(query):
    r = get(OPS, "/exposures?limit=50" + query)
    return r.json["exposures"]


def testid(t):
    return '[data-testid="%s"]' % t


def visible_any(page, prefix_list):
    return page.evaluate("""(prefixes) => {
        const out = [];
        for (const el of document.querySelectorAll('[data-testid]')) {
          const t = el.getAttribute('data-testid');
          if (!prefixes.some(p => t.startsWith(p))) continue;
          const r = el.getBoundingClientRect(), s = getComputedStyle(el);
          if (r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && s.opacity !== '0')
            out.push(t);
        }
        return out;
    }""", prefix_list)


def error_visible(page):
    loc = page.locator(testid("dashboard-error"))
    if loc.count() == 0:
        return False, ""
    vis = loc.first.is_visible()
    return vis, (loc.first.inner_text().strip() if vis else "")


def rows(page):
    return page.evaluate("""() => {
        const c = document.querySelector('[data-testid="exposures"]');
        if (!c) return null;
        return Array.from(c.children).map(e => e.getAttribute('data-testid'));
    }""")


def text(page, t):
    loc = page.locator(testid(t))
    return loc.first.inner_text().strip() if loc.count() else None


def wait_settle(page):
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(300)


def check_fleet(c, page, query, label):
    s = get(OPS, "/summary").json
    for t, k in SUMMARY_IDS.items():
        got = text(page, t)
        c.ok(got == str(s[k]), "%s: %s shows %s" % (label, t, s[k]), observed=got)
    exp = expected(query)
    got = rows(page)
    want = ["exposure-%s/%s" % (e["deployment_id"], e["advisory_id"]) for e in exp]
    c.ok(got == want, "%s: exposures children are the first %d rows in order" % (label, len(want)),
         observed=(len(got) if got else got, (got or [])[:3]), expected=(len(want), want[:3]))
    for e in exp[:50:7] + exp[-1:]:
        base = "exposure-%s/%s" % (e["deployment_id"], e["advisory_id"])
        state = "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"
        for suffix, val in [("-package", "%s %s" % (e["ecosystem"], e["package"])), ("-version", e["version"]),
                            ("-due", str(e["fix_by"])), ("-state", state)]:
            got = text(page, base + suffix)
            c.ok(got == val, "%s: %s%s = %r" % (label, base, suffix, val), observed=got)


def run(c, url, headed):
    seed()
    foreign = []
    with sync_playwright() as p:
        b = p.chromium.launch(headless=not headed)
        page = b.new_page(viewport={"width": 1280, "height": 900})
        host = urllib.parse.urlparse(url).netloc

        def on_req(r):
            u = urllib.parse.urlparse(r.url)
            if u.scheme in ("http", "https", "ws", "wss") and u.netloc != host:
                foreign.append(r.url)
        page.on("request", on_req)
        resp = page.goto(url + "/dashboard")
        c.ok(resp is not None and resp.status == 200, "GET /dashboard 200 without token",
             observed=resp.status if resp else None)
        wait_settle(page)
        for t in ["dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem"]:
            c.ok(page.locator(testid(t)).count() >= 1, "testid %s present" % t)
        opts = page.evaluate("""() => { const s = document.querySelector('[data-testid="exposures-ecosystem"]');
            return s ? [s.tagName, Array.from(s.options).map(o => o.value)] : null; }""")
        c.ok(opts is not None and opts[0] == "SELECT" and sorted(opts[1]) == sorted(["", "plain", "wren", "heron", "crane"])
             and len(opts[1]) == 5, "exposures-ecosystem is a select with the 5 values", observed=opts)
        c.ok(visible_any(page, ["summary-", "exposure-"]) == [], "before open: no summary-*/exposure-* visible",
             observed=visible_any(page, ["summary-", "exposure-"]))
        c.ok(not error_visible(page)[0], "before open: dashboard-error absent or hidden")

        # wrong tokens
        for bad, what in [("nope", "unknown token"), (s1.T1, "team token"), (s1.FEED, "feed token")]:
            page.fill(testid("dashboard-token"), bad)
            page.click(testid("dashboard-open"))
            wait_settle(page)
            vis, msg = error_visible(page)
            c.ok(vis and msg != "", "%s: dashboard-error visible with a message" % what, observed=(vis, msg))
            v = visible_any(page, ["summary-", "exposure-"])
            c.ok(v == [], "%s: no fleet shown" % what, observed=v[:5])

        # open
        page.fill(testid("dashboard-token"), OPS)
        page.click(testid("dashboard-open"))
        wait_settle(page)
        c.ok(not error_visible(page)[0], "ops token: error hidden")
        check_fleet(c, page, "", "all ecosystems")

        # filter
        for eco in ["heron", "crane", "plain", "wren", ""]:
            page.select_option(testid("exposures-ecosystem"), eco)
            wait_settle(page)
            check_fleet(c, page, ("&ecosystem=" + eco) if eco else "", "filter %r" % eco)

        # refresh keeps token and filter
        page.select_option(testid("exposures-ecosystem"), "crane")
        wait_settle(page)
        s2.scan("d03", [], day=9)
        s2.scan("d58", [("crane", "libc", "1.0-1")], day=9)
        page.click(testid("dashboard-refresh"))
        wait_settle(page)
        c.ok(page.input_value(testid("dashboard-token")) == OPS, "refresh keeps the token")
        c.ok(page.eval_on_selector(testid("exposures-ecosystem"), "s => s.value") == "crane", "refresh keeps the filter")
        check_fleet(c, page, "&ecosystem=crane", "after refresh")

        # wrong token after success hides the fleet
        page.fill(testid("dashboard-token"), "nope")
        page.click(testid("dashboard-open"))
        wait_settle(page)
        vis, msg = error_visible(page)
        v = visible_any(page, ["summary-", "exposure-"])
        c.ok(vis and v == [], "wrong token after a good open: error, no fleet", observed=(vis, v[:5]))

        # empty fleet state
        s1.reset()
        page.fill(testid("dashboard-token"), OPS)
        page.click(testid("dashboard-open"))
        wait_settle(page)
        c.ok(rows(page) == [] and text(page, "summary-open-exposures") == "0", "empty fleet: 0 rows, summary 0",
             observed=(rows(page), text(page, "summary-open-exposures")))

        # responsive: no horizontal overflow on a phone width
        seed()
        page.set_viewport_size({"width": 375, "height": 800})
        page.click(testid("dashboard-refresh"))
        wait_settle(page)
        ov = page.evaluate("() => [document.documentElement.scrollWidth, window.innerWidth]")
        c.ok(ov[0] <= ov[1] + 1, "375 px wide: no horizontal page overflow", observed=ov)
        c.ok(foreign == [], "loads nothing from another host", observed=foreign[:5])
        b.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base_url")
    ap.add_argument("-q", action="store_true")
    ap.add_argument("--headed", action="store_true")
    a = ap.parse_args()
    url = a.base_url.rstrip("/")
    s1.BASE = url
    c = Check("S2 Dashboard", "page")
    try:
        run(c, url, a.headed)
    except Exception as e:  # noqa
        RESULTS.append(("FAIL", "S2 Dashboard :: probe aborted", " %s: %s" % (type(e).__name__, str(e)[:500])))
    fails = sum(1 for r in RESULTS if r[0] == "FAIL")
    for verdict, line, detail in RESULTS:
        if verdict == "FAIL" or not a.q:
            print("%s %s%s" % (verdict, line, (" --" + detail) if detail else ""))
    print("TOTAL %d checks, %d passed, %d failed" % (len(RESULTS), len(RESULTS) - fails, fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
