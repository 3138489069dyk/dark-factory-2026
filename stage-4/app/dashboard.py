"""The operations dashboard: one self-contained page, served by this service (stage 2).

The page loads nothing from another host. It reads `/summary` and `/exposures` with the ops
token typed into `dashboard-token`, and exposes the `data-testid` names the stage requires.
"""

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title>
<style>
  body { font: 15px/1.45 system-ui, sans-serif; margin: 2rem; color: #1d2330; }
  h1 { font-size: 1.4rem; margin: 0 0 1rem; }
  .bar { display: flex; gap: .6rem; align-items: end; flex-wrap: wrap; margin-bottom: 1rem; }
  label { display: flex; flex-direction: column; font-size: .8rem; color: #4a5468; gap: .2rem; }
  input, select, button { font: inherit; padding: .35rem .5rem; }
  button { cursor: pointer; }
  .error { background: #fdecec; border: 1px solid #e3a3a3; color: #8c1d1d;
           padding: .6rem .8rem; border-radius: 6px; margin: 0 0 1rem; }
  .summary { display: flex; gap: 1.5rem; flex-wrap: wrap; margin: 0 0 1.2rem; }
  .summary div { background: #f4f6fa; border-radius: 8px; padding: .5rem .9rem; }
  .summary dt { font-size: .75rem; color: #5a6478; }
  .summary dd { margin: 0; font-size: 1.25rem; font-weight: 600; }
  table { border-collapse: collapse; width: 100%; }
  th, td { text-align: left; padding: .4rem .6rem; border-bottom: 1px solid #e2e6ee; }
  th { font-size: .75rem; color: #5a6478; text-transform: uppercase; }
  td.state-open { color: #1d6b34; }
  td.state-overdue { color: #9a5b00; }
  td.state-exploited { color: #a11b1b; font-weight: 600; }
</style>
</head>
<body>
<h1>Exposure dashboard</h1>
<div class="bar">
  <label>Ops token
    <input data-testid="dashboard-token" type="text" autocomplete="off" spellcheck="false">
  </label>
  <button data-testid="dashboard-open" type="button">Open</button>
  <button data-testid="dashboard-refresh" type="button">Refresh</button>
  <label>Ecosystem
    <select data-testid="exposures-ecosystem">
      <option value="">every ecosystem</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </label>
</div>
<div data-testid="dashboard-error" class="error" role="alert" hidden></div>
<main id="fleet" hidden>
  <dl class="summary">
    <div><dt>Day</dt><dd data-testid="summary-day"></dd></div>
    <div><dt>Open exposures</dt><dd data-testid="summary-open-exposures"></dd></div>
    <div><dt>Overdue</dt><dd data-testid="summary-overdue"></dd></div>
    <div><dt>Exploited, open</dt><dd data-testid="summary-exploited-open"></dd></div>
    <div><dt>Risk</dt><dd data-testid="summary-risk"></dd></div>
  </dl>
  <table>
    <thead><tr><th>Package</th><th>Version</th><th>Fix by</th><th>State</th></tr></thead>
    <tbody data-testid="exposures"></tbody>
  </table>
</main>
<script>
(function () {
  "use strict";
  var tokenInput = document.querySelector("[data-testid='dashboard-token']");
  var openButton = document.querySelector("[data-testid='dashboard-open']");
  var refreshButton = document.querySelector("[data-testid='dashboard-refresh']");
  var errorBox = document.querySelector("[data-testid='dashboard-error']");
  var fleet = document.getElementById("fleet");
  var ecosystem = document.querySelector("[data-testid='exposures-ecosystem']");
  var rows = document.querySelector("[data-testid='exposures']");
  var loaded = false;
  var busy = false;

  function field(name) {
    return document.querySelector("[data-testid='" + name + "']");
  }

  function showError(message) {
    loaded = false;
    errorBox.textContent = message || "the token is not the ops token";
    errorBox.hidden = false;
    fleet.hidden = true;
    rows.textContent = "";
  }

  function clearError() {
    errorBox.textContent = "";
    errorBox.hidden = true;
  }

  function get(path, token) {
    return fetch(path, { headers: { Authorization: "Bearer " + token } }).then(function (res) {
      if (!res.ok) {
        return res.json().catch(function () { return {}; }).then(function (body) {
          var message = body && body.error && body.error.message;
          throw new Error(message || "the service answered " + res.status);
        });
      }
      return res.json();
    });
  }

  function number(name, value) {
    field(name).textContent = String(value);
  }

  function rowFor(exposure) {
    var id = "exposure-" + exposure.deployment_id + "/" + exposure.advisory_id;
    var row = document.createElement("tr");
    row.setAttribute("data-testid", id);

    var packageCell = document.createElement("td");
    packageCell.setAttribute("data-testid", id + "-package");
    packageCell.textContent = exposure.ecosystem + " " + exposure.package;

    var versionCell = document.createElement("td");
    versionCell.setAttribute("data-testid", id + "-version");
    versionCell.textContent = exposure.version;

    var dueCell = document.createElement("td");
    dueCell.setAttribute("data-testid", id + "-due");
    dueCell.textContent = String(exposure.fix_by);

    var state = exposure.exploited ? "exploited" : exposure.overdue ? "overdue" : "open";
    var stateCell = document.createElement("td");
    stateCell.setAttribute("data-testid", id + "-state");
    stateCell.className = "state-" + state;
    stateCell.textContent = state;

    row.appendChild(packageCell);
    row.appendChild(versionCell);
    row.appendChild(dueCell);
    row.appendChild(stateCell);
    return row;
  }

  function showExposures(list) {
    rows.textContent = "";
    (list || []).slice(0, 50).forEach(function (exposure) {
      rows.appendChild(rowFor(exposure));
    });
  }

  function load() {
    var token = tokenInput.value.trim();
    if (!token || busy) {
      return Promise.resolve();
    }
    busy = true;
    var query = ecosystem.value ? "&ecosystem=" + encodeURIComponent(ecosystem.value) : "";
    return get("/summary", token).then(function (summary) {
      number("summary-day", summary.day);
      number("summary-open-exposures", summary.open_exposures);
      number("summary-overdue", summary.overdue);
      number("summary-exploited-open", summary.exploited_open);
      number("summary-risk", summary.risk);
      return get("/exposures?limit=50" + query, token);
    }).then(function (list) {
      showExposures(list.exposures);
      clearError();
      fleet.hidden = false;
      loaded = true;
    }).catch(function (error) {
      showError(error && error.message);
    }).then(function () {
      busy = false;
    });
  }

  openButton.addEventListener("click", load);
  refreshButton.addEventListener("click", load);
  ecosystem.addEventListener("change", function () {
    if (loaded) {
      load();
    }
  });
}());
</script>
</body>
</html>
"""
