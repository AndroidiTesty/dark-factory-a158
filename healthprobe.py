import os, sys, urllib.request
try:
    urllib.request.urlopen("http://127.0.0.1:%s/" % os.environ.get("PORT", "8080"), timeout=2).read()
except Exception as e:
    print("FAIL", e); sys.exit(1)
print("OK")
