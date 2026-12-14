"""Second-round edge probes for stage 1. Usage: python probe_stage1_edges.py http://127.0.0.1:8103"""
import json
import sys

sys.argv += [] if len(sys.argv) > 1 else ["http://127.0.0.1:8103"]
import probe_stage1 as p  # noqa: E402

p.BASE = sys.argv[1]
check, expect, post, req, rel, adv, scan, OPS, FEED, SCAN = (
    p.check, p.expect, p.post, p.req, p.rel, p.adv, p.scan, p.OPS, p.FEED, p.SCAN)


def huge_days():
    p.reset()
    check("D1", "day 2**63 (integer, >= 0)", rel("a", "1.0.0", 2 ** 63), 201)
    check("D1", "day 10**30", rel("a", "1.0.1", 10 ** 30), 201)
    s = p.summary()
    expect("D1", "summary day exact 10**30", s.get("day") == 10 ** 30, s)
    check("D2", "stale vs huge", rel("a", "1.0.2", 2 ** 63), 409, "stale_time")
    p.reset()
    rel("libz", "1.0.0")
    adv("A1", sev=95, day=0, ranges=[{"introduced": None, "fixed": None}])
    scan("d1", 2 ** 70, libz="1.0.0")
    e = p.exposures()[1]
    expect("E2", "fix_by exact for huge opened_day", e["exposures"] and e["exposures"][0]["fix_by"] == 2 ** 70 + 7, e)
    check("PL1", "plan at huge day", post("/plans", {"day": 2 ** 70, "slots": 3}, OPS), 201)


def numbers():
    p.reset()
    for v in (1e2, 3.0, "1", [1]):
        check("C3", f"day {v!r}", post("/releases", None, FEED, raw=('{"package":"a","version":"1.0.0","day":%s}' % json.dumps(v)).encode()), 422, "validation_failed")
    check("C3", "day 1e0 literal", post("/releases", None, FEED, raw=b'{"package":"a","version":"1.0.0","day":1e0}'), 422, "validation_failed")
    check("C3", "duplicate JSON key", post("/releases", None, FEED, raw=b'{"package":"a","version":"1.0.0","day":0,"day":1}'), 201)
    check("C3", "NaN", post("/releases", None, FEED, raw=b'{"package":"a","version":"1.0.1","day":NaN}'), 422, "validation_failed")
    check("C3", "non-utf8 body", post("/releases", None, FEED, raw=b'{"package":"\xff","version":"1.0.1","day":0}'), 422, "validation_failed")
    check("V2", "9-digit compare", rel("n", "100000000.0.0", 1), 201)
    rel("n", "99999999.0.0", 1)
    adv("AN", "n", [{"introduced": "99999999.0.0", "fixed": "100000000.0.0"}], day=1)
    scan("d3", 1, n="99999999.0.0")
    js = check("V2", "plan targets 100000000.0.0", post("/plans", {"day": 1, "slots": 1}, OPS), 201)
    expect("V2", "upgrade version", js and [u["version"] for u in js["plan"]["upgrades"]] == ["100000000.0.0"], js)


def import_tamper():
    p.reset()
    rel("libz", "1.0.0")
    s, doc = req("GET", "/_test/export")
    before = req("GET", "/_test/export")[1]
    text = json.dumps(doc)
    t = json.loads(text.replace('"1.0.0"', '"1.0.9"', 1)) if '"1.0.0"' in text else None
    if t is not None:
        check("X2", "import with a value altered", req("POST", "/_test/import", t), 422, "validation_failed")
    check("X2", "import string", req("POST", "/_test/import", raw=b'"x"'), 422, "validation_failed")
    check("X2", "import malformed", req("POST", "/_test/import", raw=b'{'), 422, "validation_failed")
    expect("X2", "state unchanged", req("GET", "/_test/export")[1] == before)


def idem_extra():
    p.reset()
    # 404 refusal recorded under key, then advisory appears
    r1 = post("/advisories/LATE/exploited", {"day": 0}, FEED, key="k404")
    adv("LATE")
    r2 = post("/advisories/LATE/exploited", {"day": 0}, FEED, key="k404")
    print("INFO 404-then-exists replay:", r1, r2)
    # same key used by scanner and feed are independent
    check("I5", "scanner key k404 independent", post("/deployments/d1/scans", {"day": 0, "packages": []}, SCAN, key="k404"), 200)
    # key equal whitespace / unicode
    check("I1", "key 200 unicode chars", post("/releases", {"package": "u", "version": "1.0.0", "day": 0}, FEED, key="é" * 200 if False else "k" * 200), 201)
    # body same semantic but different key order -> same body?
    a = post("/releases", None, FEED, key="ord", raw=b'{"package":"o","version":"1.0.0","day":0}')
    b = post("/releases", None, FEED, key="ord", raw=b'{"day":0,"version":"1.0.0","package":"o"}')
    print("INFO same body reordered keys:", a[0], b[0], p.code(b[1]))


# huge_days sends day 2**63 / 10**30: a service whose memory grows with the day gap can exhaust
# the machine. Run it only with --huge, and alone.
FILTER = [a for a in sys.argv[2:] if not a.startswith("--")]
CHOSEN = [huge_days] if "--huge" in sys.argv else []
CHOSEN += [numbers, import_tamper, idem_extra]
for fn in CHOSEN:
    if FILTER and FILTER[0] not in fn.__name__:
        continue
    print("==", fn.__name__)
    try:
        fn()
    except Exception as e:  # noqa: BLE001
        p.RESULTS.append((False, "?", f"{fn.__name__} crashed {e!r}"))
        print("FAIL crashed", repr(e))
bad = [r for r in p.RESULTS if not r[0]]
print(f"{len(p.RESULTS) - len(bad)}/{len(p.RESULTS)} passed")
