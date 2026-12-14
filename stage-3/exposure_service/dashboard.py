"""GET /dashboard (stage 2, "Dashboard"): one self-contained page, nothing from other hosts.

The page reads GET /summary and GET /exposures with the ops token typed into it. The fleet
section is empty and hidden until a read succeeds; a refused token shows `dashboard-error`
and clears the fleet.
"""

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Exposure dashboard</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 1.5rem; color: #1d2330; }
  header { display: flex; gap: .5rem; align-items: center; flex-wrap: wrap; }
  input { padding: .3rem .5rem; min-width: 18rem; }
  button, select { padding: .3rem .7rem; }
  #error { color: #a3141e; margin: .8rem 0; }
  .summary { display: flex; gap: 1.5rem; margin: 1rem 0; }
  .summary div { display: flex; flex-direction: column; }
  .summary span.label { font-size: .8rem; color: #5a6275; }
  .summary span.value { font-size: 1.4rem; font-variant-numeric: tabular-nums; }
  .row { display: grid; grid-template-columns: 8rem 8rem 12rem 10rem 5rem 6rem;
         gap: .5rem; padding: .2rem 0; border-bottom: 1px solid #e3e6ec; }
  .head { font-weight: 600; }
</style>
</head>
<body>
<h1>Exposure</h1>
<header>
  <label for="token">Ops token</label>
  <input id="token" data-testid="dashboard-token" type="password" autocomplete="off">
  <button id="open" data-testid="dashboard-open" type="button">Open</button>
  <button id="refresh" data-testid="dashboard-refresh" type="button">Refresh</button>
  <label for="eco">Ecosystem</label>
  <select id="eco" data-testid="exposures-ecosystem">
    <option value="">all</option>
    <option value="plain">plain</option>
    <option value="wren">wren</option>
    <option value="heron">heron</option>
    <option value="crane">crane</option>
  </select>
</header>
<p id="error" data-testid="dashboard-error" hidden></p>
<section id="fleet" hidden></section>
<script>
(function () {
  "use strict";
  var tokenInput = document.getElementById("token");
  var eco = document.getElementById("eco");
  var errorBox = document.getElementById("error");
  var fleet = document.getElementById("fleet");
  var opened = false;
  var sequence = 0;

  function el(tag, testid, text, cls) {
    var node = document.createElement(tag);
    if (testid) { node.setAttribute("data-testid", testid); }
    if (text !== undefined) { node.textContent = text; }
    if (cls) { node.className = cls; }
    return node;
  }

  function fail(message) {
    fleet.hidden = true;
    fleet.replaceChildren();
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  function read(path, token) {
    return fetch(path, {headers: {"Authorization": "Bearer " + token}, cache: "no-store"})
      .then(function (r) {
        return r.json().catch(function () { return null; }).then(function (body) {
          if (!r.ok) {
            var msg = body && body.error ? body.error.message : ("HTTP " + r.status);
            throw new Error(r.status === 401 || r.status === 403
              ? "That token is not the ops token (" + msg + ")." : msg);
          }
          return body;
        });
      });
  }

  function state(e) {
    if (e.exploited) { return "exploited"; }
    if (e.overdue) { return "overdue"; }
    return "open";
  }

  function render(summary, page) {
    var parts = [];
    var box = el("div", null, undefined, "summary");
    [["day", "Day"], ["open-exposures", "Open exposures"], ["overdue", "Overdue"],
     ["exploited-open", "Exploited open"], ["risk", "Risk"]].forEach(function (f) {
      var field = f[0].replace(/-/g, "_");
      var cell = el("div");
      cell.appendChild(el("span", null, f[1], "label"));
      cell.appendChild(el("span", "summary-" + f[0], String(summary[field]), "value"));
      box.appendChild(cell);
    });
    parts.push(box);
    var head = el("div", null, undefined, "row head");
    ["Deployment", "Advisory", "Package", "Version", "Due", "State"].forEach(function (t) {
      head.appendChild(el("span", null, t));
    });
    parts.push(head);
    var list = el("div", "exposures");
    page.exposures.slice(0, 50).forEach(function (e) {
      var id = "exposure-" + e.deployment_id + "/" + e.advisory_id;
      var row = el("div", id, undefined, "row");
      row.appendChild(el("span", null, e.deployment_id));
      row.appendChild(el("span", null, e.advisory_id));
      row.appendChild(el("span", id + "-package", e.ecosystem + " " + e.package));
      row.appendChild(el("span", id + "-version", e.version));
      row.appendChild(el("span", id + "-due", String(e.fix_by)));
      row.appendChild(el("span", id + "-state", state(e)));
      list.appendChild(row);
    });
    parts.push(list);
    errorBox.hidden = true;
    errorBox.textContent = "";
    fleet.replaceChildren.apply(fleet, parts);
    fleet.hidden = false;
  }

  function load() {
    var token = tokenInput.value.trim();
    var mine = ++sequence;
    if (!token) { fail("Enter the ops token."); return; }
    var query = "/exposures?limit=50" + (eco.value ? "&ecosystem=" + encodeURIComponent(eco.value) : "");
    Promise.all([read("/summary", token), read(query, token)]).then(function (got) {
      if (mine !== sequence) { return; }
      opened = true;
      render(got[0], got[1]);
    }).catch(function (e) {
      if (mine !== sequence) { return; }
      opened = false;
      fail(e.message || "The fleet could not be read.");
    });
  }

  document.getElementById("open").addEventListener("click", load);
  document.getElementById("refresh").addEventListener("click", load);
  tokenInput.addEventListener("keydown", function (e) { if (e.key === "Enter") { load(); } });
  eco.addEventListener("change", function () { if (opened) { load(); } });
})();
</script>
</body>
</html>
"""
