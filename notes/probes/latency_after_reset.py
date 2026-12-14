"""Time the first requests after /_test/reset on a service that holds a full quarter.
Usage: python latency_after_reset.py URL"""
import sys, time, uuid, json, urllib.request
sys.path.insert(0, r"C:\a158\starfield-buildathon-2026\challenges\exposure\test")
import world_1 as sim
url = sys.argv[1]
q = sim.make_quarter(2)
def call(m, p, body=None, tok=None):
    h = {"Content-Type": "application/json"}
    if tok: h["Authorization"] = "Bearer " + tok; h["Idempotency-Key"] = uuid.uuid4().hex
    r = urllib.request.Request(url + p, data=json.dumps(body).encode() if body is not None else None, method=m, headers=h)
    t = time.monotonic()
    with urllib.request.urlopen(r, timeout=30) as resp: resp.read()
    return time.monotonic() - t
for rnd in range(3):
    tr = call("POST", "/_test/reset", q["reset"])
    feed = q["reset"]["feed_token"]
    times = [call("POST", "/releases", {**rel, "day": 0}, feed) for rel in q["days"][0]["releases"][:300]]
    worst = max(times)
    print(f"round {rnd}: reset {tr:.3f}s, {len(times)} releases, worst {worst:.3f}s at #{times.index(worst)}, >0.5s: {sum(t > 0.5 for t in times)}")
