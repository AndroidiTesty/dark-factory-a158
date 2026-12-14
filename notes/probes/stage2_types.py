"""Wrong JSON types in every field of every stage-2 POST must be 422, never 500."""
import sys
import probe_stage1 as p
p.BASE = sys.argv[1]
p.reset()
p.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, p.FEED)
p.post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 1, "likelihood": 1, "day": 0}, p.FEED)
BASES = {
    "/releases": ({"ecosystem": "plain", "package": "libz", "version": "1.1.0", "day": 0}, p.FEED),
    "/yanks": ({"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}, p.FEED),
    "/advisories": ({"advisory_id": "B", "ecosystem": "plain", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": None}], "severity": 1, "likelihood": 1, "day": 0}, p.FEED),
    "/deployments/d1/scans": ({"day": 0, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]}, p.SCAN),
    "/deployments/d1/changes": ({"day": 0, "criticality": 2, "windows": [1]}, p.OPS),
    "/freezes": ({"deployment_id": "d1", "from": 0, "until": 1, "day": 0}, p.OPS),
    "/tokens": ({"team_id": "t1", "token": "zz", "day": 0}, p.OPS),
    "/plans": ({"day": 0, "slots": 1}, p.OPS),
    "/advisories/A1/exploited": ({"day": 0}, p.FEED),
}
BAD = [[1, 2], {"a": 1}, 1.5, True, None]
bad500 = 0
def paths(obj, prefix=()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield prefix + (k,)
            yield from paths(v, prefix + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield prefix + (i,)
            yield from paths(v, prefix + (i,))
import copy
def setp(o, path, val):
    for k in path[:-1]: o = o[k]
    o[path[-1]] = val
for url, (body, tok) in BASES.items():
    for path in paths(body):
        for bad in BAD:
            b = copy.deepcopy(body); setp(b, path, bad)
            s, js = p.post(url, b, tok)
            if s >= 500 or s in (200, 201) and not (bad is None and path[-1] in ("introduced", "fixed")):
                print("ODD", url, path, repr(bad), s, str(js)[:150]); bad500 += s >= 500
    for bad in BAD:
        s, js = p.post(url, bad, tok)
        if s >= 500: print("ODD body", url, repr(bad), s); bad500 += 1
print("500s:", bad500)
