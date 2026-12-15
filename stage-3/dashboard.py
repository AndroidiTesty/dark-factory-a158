"""The operations dashboard served at GET /dashboard (stage 2, Dashboard).

One self-contained page: inline CSS and JavaScript, no other host. It reads `/summary` and
`/exposures` with the ops token typed into it. Until a read succeeds, no fleet data is visible;
a token that is not the ops token shows only the error.
"""

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure · Operations</title>
<style>
  :root {
    --bg: #f5f6f8; --panel: #ffffff; --ink: #1d2330; --muted: #5d6677; --line: #e1e4ea;
    --accent: #2f5bd3; --accent-ink: #ffffff; --open: #2f6f4f; --open-bg: #e5f3eb;
    --overdue: #8a5a00; --overdue-bg: #fdf1d8; --exploited: #a12626; --exploited-bg: #fbe3e3;
    --error: #a12626; --error-bg: #fdecec;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font: 15px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
         background: var(--bg); color: var(--ink); }
  header { background: #1d2330; color: #fff; padding: 14px 24px; }
  header h1 { margin: 0; font-size: 18px; font-weight: 600; letter-spacing: .2px; }
  header p { margin: 2px 0 0; color: #b9c0cf; font-size: 13px; }
  main { max-width: 1120px; margin: 0 auto; padding: 20px 16px 40px; }
  .panel { background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
           padding: 16px; margin-bottom: 16px; }
  form.connect { display: flex; flex-wrap: wrap; gap: 8px; align-items: flex-end; }
  label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px;
          text-transform: uppercase; letter-spacing: .4px; }
  .field { flex: 1 1 260px; }
  input, select, button { font: inherit; border-radius: 7px; }
  input, select { width: 100%; padding: 8px 10px; border: 1px solid #c8cdd7; background: #fff; }
  input:focus, select:focus, button:focus-visible { outline: 2px solid var(--accent);
                                                     outline-offset: 1px; }
  button { padding: 8px 16px; border: 1px solid var(--accent); background: var(--accent);
           color: var(--accent-ink); cursor: pointer; font-weight: 600; }
  button.secondary { background: #fff; color: var(--accent); }
  button:disabled { opacity: .6; cursor: progress; }
  .error { margin-top: 12px; padding: 10px 12px; border-radius: 7px; color: var(--error);
           background: var(--error-bg); border: 1px solid #f3c2c2; }
  .hint { color: var(--muted); margin: 10px 0 0; font-size: 14px; }
  .hidden { display: none !important; }
  .tiles { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px;
           margin-bottom: 16px; }
  .tile { background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
          padding: 12px 14px; }
  .tile .label { font-size: 12px; color: var(--muted); text-transform: uppercase;
                 letter-spacing: .4px; }
  .tile .value { font-size: 26px; font-weight: 650; font-variant-numeric: tabular-nums;
                 margin-top: 2px; word-break: break-all; }
  .tile.warn .value { color: var(--overdue); }
  .tile.bad .value { color: var(--exploited); }
  .toolbar { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end;
             justify-content: space-between; margin-bottom: 12px; }
  .toolbar h2 { margin: 0; font-size: 16px; }
  .toolbar .controls { display: flex; gap: 8px; align-items: flex-end; }
  .toolbar select { width: 180px; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line);
           vertical-align: top; }
  th { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .4px;
       font-weight: 600; background: #fafbfc; }
  td.num { font-variant-numeric: tabular-nums; }
  .badge { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 13px;
           font-weight: 600; }
  .badge.open { color: var(--open); background: var(--open-bg); }
  .badge.overdue { color: var(--overdue); background: var(--overdue-bg); }
  .badge.exploited { color: var(--exploited); background: var(--exploited-bg); }
  .caption { margin: 0 0 10px; color: var(--muted); font-size: 14px; }
  .caption strong { color: var(--ink); font-variant-numeric: tabular-nums; }
  .empty { margin: 8px 0 0; padding: 18px 12px; text-align: center; color: var(--muted);
           border: 1px dashed var(--line); border-radius: 8px; }
  @media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 640px) {
    .tiles { grid-template-columns: 1fr 1fr; }
    .toolbar .controls { width: 100%; }
    .toolbar select { flex: 1; width: auto; }
    thead { display: none; }
    table, tbody, tr, td { display: block; width: 100%; }
    tr { border: 1px solid var(--line); border-radius: 8px; margin-bottom: 10px; padding: 6px 0; }
    td { border: 0; padding: 4px 12px; }
    td::before { content: attr(data-label); display: inline-block; min-width: 96px;
                 color: var(--muted); font-size: 12px; text-transform: uppercase; }
  }
</style>
</head>
<body>
<header>
  <h1>Exposure — operations dashboard</h1>
  <p>Open exposures across the fleet, read with the operations token.</p>
</header>
<main>
  <section class="panel">
    <form class="connect" id="connect" autocomplete="off">
      <div class="field">
        <label for="token">Ops token</label>
        <input id="token" data-testid="dashboard-token" type="password"
               placeholder="Paste the operations token" spellcheck="false">
      </div>
      <button type="submit" id="open" data-testid="dashboard-open">Open</button>
      <button type="button" id="refresh" class="secondary" data-testid="dashboard-refresh">Refresh</button>
    </form>
    <div id="error" class="error hidden" role="alert" data-testid="dashboard-error"></div>
    <p id="intro" class="hint">Enter the ops token and choose Open to see the fleet.</p>
  </section>

  <div id="fleet" class="hidden" aria-live="polite">
    <section class="tiles">
      <div class="tile"><div class="label">Day</div>
        <div class="value" data-testid="summary-day" id="s-day"></div></div>
      <div class="tile"><div class="label">Open exposures</div>
        <div class="value" data-testid="summary-open-exposures" id="s-open"></div></div>
      <div class="tile warn"><div class="label">Overdue</div>
        <div class="value" data-testid="summary-overdue" id="s-overdue"></div></div>
      <div class="tile bad"><div class="label">Exploited open</div>
        <div class="value" data-testid="summary-exploited-open" id="s-exploited"></div></div>
      <div class="tile"><div class="label">Risk</div>
        <div class="value" data-testid="summary-risk" id="s-risk"></div></div>
    </section>

    <section class="panel">
      <div class="toolbar">
        <h2>Open exposures</h2>
        <div class="controls">
          <div>
            <label for="ecosystem">Ecosystem</label>
            <select id="ecosystem" data-testid="exposures-ecosystem">
              <option value="">All ecosystems</option>
              <option value="plain">plain</option>
              <option value="wren">wren</option>
              <option value="heron">heron</option>
              <option value="crane">crane</option>
            </select>
          </div>
        </div>
      </div>
      <p id="caption" class="caption" aria-live="polite"></p>
      <table id="table">
        <thead><tr><th>Deployment</th><th>Advisory</th><th>Package</th><th>Version</th>
          <th>Fix by</th><th>State</th></tr></thead>
        <tbody data-testid="exposures" id="rows"></tbody>
      </table>
      <p id="empty" class="empty hidden">No open exposures<span id="empty-scope"></span>.</p>
    </section>
  </div>
</main>
<script>
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var token = "";          // the token of the last successful open
  var opened = false;
  var sequence = 0;        // ignores answers to superseded reads

  function setBusy(busy) {
    $("open").disabled = busy;
    $("refresh").disabled = busy;
    $("open").textContent = busy ? "Loading…" : "Open";
  }

  function showError(message) {
    opened = false;
    $("fleet").classList.add("hidden");
    $("rows").textContent = "";
    $("caption").textContent = "";
    ["s-day", "s-open", "s-overdue", "s-exploited", "s-risk"].forEach(function (id) {
      $(id).textContent = "";
    });
    $("intro").classList.add("hidden");
    $("error").textContent = message;
    $("error").classList.remove("hidden");
  }

  function read(path, using) {
    return fetch(path, { headers: { "Authorization": "Bearer " + using },
                         cache: "no-store" }).then(function (resp) {
      if (resp.status === 401 || resp.status === 403) {
        throw new Error("That token is not the operations token. Check it and try again.");
      }
      if (!resp.ok) { throw new Error("The service answered " + resp.status + "."); }
      return resp.json();
    }, function () {
      throw new Error("The service could not be reached. Try again.");
    });
  }

  function cell(row, testid, text, label, cls) {
    var td = document.createElement("td");
    if (testid) { td.setAttribute("data-testid", testid); }
    if (cls) { td.className = cls; }
    td.setAttribute("data-label", label);
    td.textContent = text;
    row.appendChild(td);
    return td;
  }

  function stateOf(e) {
    return e.exploited ? "exploited" : (e.overdue ? "overdue" : "open");
  }

  // The caption above the table: how many of the open exposures the table shows.
  function caption(shown, more, ecosystem, total) {
    var node = $("caption");
    node.textContent = "";
    if (shown === 0) { node.classList.add("hidden"); return; }
    node.classList.remove("hidden");
    function add(text, strong) {
      var part = document.createElement(strong ? "strong" : "span");
      part.textContent = text;
      node.appendChild(part);
    }
    add("Showing ");
    if (!ecosystem) {
      add(String(shown), true); add(" of "); add(String(total), true);
      add(" open exposures, by deployment then advisory.");
    } else if (more) {
      add("the first "); add(String(shown), true);
      add(" open " + ecosystem + " exposures; more exist.");
    } else {
      add("all "); add(String(shown), true);
      add(" open " + ecosystem + " exposure" + (shown === 1 ? "" : "s") + ".");
    }
  }

  function render(summary, page, ecosystem) {
    $("s-day").textContent = String(summary.day);
    $("s-open").textContent = String(summary.open_exposures);
    $("s-overdue").textContent = String(summary.overdue);
    $("s-exploited").textContent = String(summary.exploited_open);
    $("s-risk").textContent = String(summary.risk);
    var body = $("rows");
    body.textContent = "";
    page.exposures.slice(0, 50).forEach(function (e) {
      var id = "exposure-" + e.deployment_id + "/" + e.advisory_id;
      var tr = document.createElement("tr");
      tr.setAttribute("data-testid", id);
      cell(tr, null, e.deployment_id, "Deployment");
      cell(tr, null, e.advisory_id, "Advisory");
      cell(tr, id + "-package", e.ecosystem + " " + e.package, "Package");
      cell(tr, id + "-version", e.version, "Version");
      cell(tr, id + "-due", String(e.fix_by), "Fix by", "num");
      var state = stateOf(e);
      var td = cell(tr, null, "", "State");
      var badge = document.createElement("span");
      badge.className = "badge " + state;
      badge.setAttribute("data-testid", id + "-state");
      badge.textContent = state;
      td.appendChild(badge);
      body.appendChild(tr);
    });
    var shown = Math.min(page.exposures.length, 50);
    var more = page.has_more || page.exposures.length > 50;
    $("empty").classList.toggle("hidden", shown !== 0);
    $("table").classList.toggle("hidden", shown === 0);
    $("empty-scope").textContent = ecosystem ? " in " + ecosystem : "";
    caption(shown, more, ecosystem, summary.open_exposures);
    $("error").classList.add("hidden");
    $("error").textContent = "";
    $("intro").classList.add("hidden");
    $("fleet").classList.remove("hidden");
    opened = true;
  }

  function load(using) {
    var mine = ++sequence;
    var ecosystem = $("ecosystem").value;
    var query = "/exposures?limit=50" + (ecosystem ? "&ecosystem=" + encodeURIComponent(ecosystem) : "");
    setBusy(true);
    return Promise.all([read("/summary", using), read(query, using)]).then(function (got) {
      if (mine !== sequence) { return; }
      token = using;
      render(got[0], got[1], ecosystem);
    }, function (err) {
      if (mine !== sequence) { return; }
      showError(err.message);
    }).then(function () { if (mine === sequence) { setBusy(false); } });
  }

  $("connect").addEventListener("submit", function (event) {
    event.preventDefault();
    var typed = $("token").value.trim();
    if (!typed) { showError("Enter the operations token first."); return; }
    load(typed);
  });
  $("refresh").addEventListener("click", function () {
    var typed = $("token").value.trim() || token;
    if (!typed) { showError("Enter the operations token first."); return; }
    load(typed);
  });
  $("ecosystem").addEventListener("change", function () {
    if (opened && token) { load(token); }
  });
})();
</script>
</body>
</html>
"""
