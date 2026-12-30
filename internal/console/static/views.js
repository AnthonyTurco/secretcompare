"use strict";
let filters = {},
  baseline = null,
  reportMode = "executive",
  viewName = "";
const views = new Map();
const facetChoices = {
  provider: ["AWS", "Azure", "Cross-cloud"],
  account: [],
  region: [],
  environment: ["Production", "Staging", "Development", "Test", "Unknown"],
  age: ["30", "60", "90", "180", "365", "Unknown"],
  coverage: ["Complete", "Incomplete", "Inaccessible", "Unknown"],
  risk: ["P1", "P2", "P3"],
  verification: ["Verified", "Partially verified", "Unverified"],
  minAccounts: null,
  minVaults: null,
  minSecrets: null,
  owner: [],
  state: ["Open", "In progress", "Blocked", "Resolved", "Accepted risk"],
  due: ["Overdue", "Today", "Upcoming", "No date", "Closed"],
  before: null,
};
function reportWithEdits() {
  return {
    ...doc,
    findings: allGroups,
    remediation: Object.fromEntries(owners),
  };
}
function isFiltered() {
  return Object.keys(filters).length > 0;
}
function resetReporting() {
  Advisor.newReport();
  filters = {};
  baseline = null;
  viewName = "";
  page = 0;
  for (const id of ["comparison", "reportBody", "vaults", "iam", "planbody"])
    $(id).replaceChildren();
  $("facets").hidden = true;
  $("toggleFilters").setAttribute("aria-expanded", "false");
  renderFilters();
}
function filterLabel(k, v) {
  return (
    Reporting.facets[k] +
    " · " +
    (Array.isArray(v)
      ? v.join(", ")
      : k === "age" && v !== "Unknown"
        ? v + "+ days"
        : v)
  );
}
function viewCaption() {
  const parts = Object.entries(filters).map(([k, v]) => filterLabel(k, v));
  return (
    [viewName, doc.meta.filtered ? "Imported subset" : "", ...parts]
      .filter(Boolean)
      .join(" / ") || "All findings"
  );
}
function renderFilters() {
  const values = (k, list) =>
    uniq([
      ...list,
      ...(Array.isArray(filters[k])
        ? filters[k]
        : filters[k]
          ? [filters[k]]
          : []),
    ]).sort();
  facetChoices.account = values(
    "account",
    doc.coverage.map((c) => c.account_id),
  );
  facetChoices.region = values("region", doc.coverage.map(region));
  facetChoices.owner = values("owner", [
    "Unassigned",
    ...[...owners.values()].map((a) => a.owner).filter(Boolean),
  ]);
  $("query").value = filters.query || "";
  $("filter").value = filters.filter || "";
  $("facets").innerHTML =
    Object.entries(facetChoices)
      .map(([k, list]) => {
        const attrs = 'id="facet-' + k + '" data-key="' + k + '"';
        const multiple = k === "account" || k === "region";
        return (
          "<label>" +
          Reporting.facets[k] +
          (multiple ? " · multiple" : "") +
          (list
            ? "<select " +
              attrs +
              (multiple
                ? ' multiple size="3">'
                : '><option value="">All</option>') +
              list
                .map(
                  (v) =>
                    '<option value="' +
                    esc(v) +
                    '"' +
                    ((multiple ? filters[k]?.includes(v) : filters[k] === v)
                      ? " selected"
                      : "") +
                    ">" +
                    esc(k === "age" && v !== "Unknown" ? v + "+ days" : v) +
                    "</option>",
                )
                .join("") +
              "</select>"
            : "<input " +
              attrs +
              ' type="' +
              (k === "before"
                ? 'date"'
                : 'number" min="1" max="9999999" placeholder="Any"') +
              ' value="' +
              esc(filters[k]) +
              '">') +
          "</label>"
        );
      })
      .join("") +
    "<p>Only matching locations are shown. Priority, scope and minimum sizes use the original group. Use Ctrl or ⌘ to select several accounts or regions. Environment is inferred from names. Age uses the last change at scan time, or today if scan time is unavailable.</p>";
}
function refreshView(next = tab) {
  Advisor.reset();
  resetNetwork();
  detailFocus = null;
  scoped = Reporting.project(reportWithEdits(), filters);
  groups = scoped.findings;
  page = 0;
  $("chips").hidden = !isFiltered() && !viewName;
  $("chips").innerHTML =
    (viewName ? "<strong>" + esc(viewName) + "</strong>" : "") +
    Object.entries(filters)
      .map(
        ([k, v]) =>
          '<button data-clear="' +
          k +
          '" title="Remove ' +
          esc(Reporting.facets[k]) +
          '">' +
          esc(filterLabel(k, v)) +
          " ×</button>",
      )
      .join("") +
    '<button class="link" id="clearAll">Clear all</button><small>' +
    groups.length +
    " of " +
    allGroups.length +
    " groups · Matching locations only</small>";
  $("clearAll").onclick = clearFilters;
  renderMetrics();
  switchTab(next);
}
function setFilter(k, v) {
  if (!v || !v.length) delete filters[k];
  else filters[k] = v;
  viewName = "";
  refreshView();
}
function clearFilters() {
  filters = {};
  viewName = "";
  renderFilters();
  refreshView();
}
$("chips").addEventListener("click", (e) => {
  const k = e.target.dataset.clear;
  if (k) {
    setFilter(k, "");
    renderFilters();
  }
});
$("toggleFilters").onclick = () => {
  $("facets").hidden = !$("facets").hidden;
  if (!$("facets").hidden) renderFilters();
  $("toggleFilters").setAttribute("aria-expanded", String(!$("facets").hidden));
};
$("query").oninput = (e) => setFilter("query", e.target.value);
$("filter").onchange = (e) => setFilter("filter", e.target.value);
$("facets").onchange = (e) => {
  const t = e.target;
  if (t.type === "number" && t.value && t.checkValidity())
    t.value = String(t.valueAsNumber);
  if (!t.reportValidity()) return;
  setFilter(
    t.dataset.key,
    t.multiple ? [...t.selectedOptions].map((o) => o.value) : t.value,
  );
};
function scheduleUpdate(t) {
  const applies =
    t.dataset.name === "owner"
      ? filters.owner
      : t.dataset.name === "due"
        ? filters.due || filters.before
        : filters.state || filters.due;
  if (!applies) return;
  // Keep the current input mounted until the edit is committed.
  t.onchange = () => {
    if (tab === "plan") {
      renderFilters();
      refreshView();
    }
  };
}
function saveNamed(name, q) {
  views.set(name, { name, version: 1, filters: structuredClone(q) });
  renderViews();
}
function renderViews() {
  $("viewList").replaceChildren();
  for (const [name, v] of views) {
    const row = document.createElement("div");
    row.innerHTML =
      '<button class="link">' +
      esc(name) +
      "</button><button>Download</button><button>Remove</button>";
    const [apply, get, remove] = row.children;
    apply.onclick = () => {
      filters = structuredClone(v.filters);
      viewName = name;
      renderFilters();
      refreshView();
      $("viewDialog").close();
    };
    get.onclick = () =>
      download(
        "secretcompare.view.json",
        JSON.stringify(v, null, 2),
        "application/json",
      );
    remove.onclick = () => {
      views.delete(name);
      renderViews();
    };
    $("viewList").append(row);
  }
}
$("savedViews").onclick = () => {
  $("viewName").value = viewName;
  $("viewError").textContent = "";
  renderViews();
  $("viewDialog").showModal();
};
$("closeViews").onclick = () => $("viewDialog").close();
$("saveView").onclick = () => {
  const name = $("viewName").value.trim();
  if (!name || views.has(name)) {
    $("viewError").textContent = "Choose a unique view name.";
    return;
  }
  viewName = name;
  saveNamed(name, filters);
  refreshView();
  $("viewError").textContent =
    "Saved. Select the view name to apply or download a copy.";
};
$("loadView").onclick = () => $("viewFile").click();
$("viewFile").onchange = async (e) => {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  try {
    if (file.size > 262144) throw Error();
    const v = JSON.parse(await file.text());
    if (
      v.version !== 1 ||
      typeof v.name !== "string" ||
      !v.name.trim() ||
      v.name.length > 72 ||
      !Reporting.validate(v.filters)
    )
      throw Error();
    const allowed = {
      ...facetChoices,
      filter: [...$("filter").options].map((o) => o.value),
    };
    for (const [k, value] of Object.entries(v.filters)) {
      if (
        !["owner", "account", "region"].includes(k) &&
        Array.isArray(allowed[k]) &&
        !allowed[k].includes(value)
      )
        throw Error();
    }
    if (views.has(v.name)) {
      $("viewError").textContent =
        "Remove the existing view with this name first.";
      return;
    }
    saveNamed(v.name, v.filters);
    $("viewList").lastElementChild.firstElementChild.click();
  } catch {
    $("viewError").textContent = "Choose a valid Secret Compare view file.";
  }
};
function reportHead() {
  return (
    '<p class="scopeLine">' +
    esc(viewCaption()) +
    (isFiltered()
      ? " · Matching locations only. Scope and priority use the original group."
      : "") +
    " · " +
    plural(groups.length, "group") +
    " · " +
    esc(doc.meta.run_id) +
    " · " +
    (doc.meta.coverage_unknown
      ? "Unknown coverage"
      : doc.meta.incomplete
        ? "Incomplete coverage"
        : "Complete source coverage") +
    "</p>"
  );
}
function reportTable(rows) {
  return table(
    [
      "Group",
      "Priority",
      "Scope",
      "Secrets",
      "Accounts",
      "Verification",
      "Owner",
      "Status",
      "Due date",
    ],
    rows.map((f) => {
      const a = owners.get(f.label) || {};
      return [
        f.label,
        "P" + priority(f),
        category(f),
        f.members.length,
        accounts(f).length,
        status(f),
        a.owner || "Unassigned",
        a.status || "Open",
        a.due || "—",
      ];
    }),
  );
}
function renderReports() {
  const op = reportMode === "operational";
  $("executive").setAttribute("aria-pressed", String(!op));
  $("operational").setAttribute("aria-pressed", String(op));
  const actions = groups.map((f) => owners.get(f.label) || {});
  const overdue = actions.filter(
    (a) => Reporting.due(a, Reporting.today()) === "Overdue",
  ).length;
  const open = groups.filter(
    (f, i) => !["Resolved", "Accepted risk"].includes(actions[i].status),
  );
  const high = open.filter((f) => priority(f) === 1);
  const cloudCount = groups.filter((f) => category(f) === "Cross-cloud").length;
  const bars = [1, 2, 3]
    .map((p, i) => {
      const n = groups.filter((f) => priority(f) === p).length;
      return (
        '<button class="breakdown" data-priority="P' +
        p +
        '"><span>P' +
        p +
        " · " +
        ["Across accounts", "Across vaults", "Within a vault"][i] +
        '</span><progress max="' +
        Math.max(groups.length, 1) +
        '" value="' +
        n +
        '"></progress><b>' +
        n +
        "</b></button>"
      );
    })
    .join("");
  $("reportBody").innerHTML =
    reportHead() +
    "<h2>" +
    (op ? "Operational report" : "Executive summary") +
    "</h2>" +
    (groups.length
      ? "<p>" +
        plural(open.length, "open group") +
        " · " +
        high.length +
        " open P1 · " +
        overdue +
        " overdue · " +
        actions.filter((a) => !a.owner).length +
        " unassigned · " +
        cloudCount +
        " cross-cloud</p>"
      : "<p>No groups match this view. Review scope and coverage before drawing conclusions.</p>") +
    (op
      ? reportTable(groups) + planHTML(false)
      : '<div class="reportGrid"><section><h3>Groups by priority</h3>' +
        bars +
        "</section><section><h3>Review priorities</h3><p>" +
        (high.length
          ? "Confirm owners and plan separate credentials for " +
            plural(high.length, "open cross-account group") +
            "."
          : "No open cross-account groups in this view.") +
        "</p><p>" +
        plural(
          groups.filter((f) => !f.verified || f.unverified).length,
          "group",
        ) +
        " need verification. " +
        (doc.meta.incomplete
          ? "Resolve coverage gaps before closing the assessment."
          : "Validate rotation with a repeat scan.") +
        "</p></section></div><h3>Largest open reuse groups</h3>" +
        reportTable(
          open.sort((a, b) => b.members.length - a.members.length).slice(0, 5),
        ));
  for (const b of $("reportBody").querySelectorAll("[data-priority]"))
    b.onclick = () => {
      setFilter("risk", b.dataset.priority);
      renderFilters();
      switchTab("overview");
    };
}
for (const mode of ["executive", "operational"])
  $(mode).onclick = () => {
    reportMode = mode;
    renderReports();
  };
$("printReport").onclick = () => window.print();
function comparisonRows() {
  const diff = Reporting.compare(scoped, Reporting.project(baseline, filters));
  return {
    diff,
    patterns: [
      [diff.added, "New", doc],
      [diff.absent, "Absent", baseline],
      [diff.same, "Recurring", doc],
    ],
  };
}
function renderHistory() {
  $("saveFiltered").disabled = !baseline;
  const target = $("comparison");
  if (!baseline) {
    target.innerHTML =
      "<h3>Choose a baseline</h3><p>Load an earlier Secret Compare JSON, Excel or CSV report. For CSV, select its coverage file too if available. Your current scan stays open.</p>";
    return;
  }
  const { diff, patterns } = comparisonRows();
  target.innerHTML =
    '<button id="forget" class="link">Remove baseline</button><h3>' +
    esc(baseline.meta.run_id) +
    " → " +
    esc(doc.meta.run_id) +
    "</h3>" +
    reportHead() +
    "<p>Comparing sets of account, vault and secret names. A recurring pattern may involve a different value. Changed membership appears as one absent and one new pattern.</p>" +
    (!diff.comparable
      ? '<div class="callout">Scope is filtered, incomplete or different. Absence does not prove remediation.</div>'
      : "<p>Vault lists match. Check comparison settings and verify retirement separately.</p>") +
    table(
      ["New in current", "Seen in both", "Absent from current"],
      [[diff.added.length, diff.same.length, diff.absent.length]],
    ) +
    table(
      ["Pattern", "Run", "Group", "Scope", "Locations"],
      patterns.flatMap(([rows, state, r]) =>
        rows.map((f) => [
          state,
          r.meta.run_id,
          f.label,
          category(f),
          f.members.map((m) => m.vault_id + " / " + m.secret_name).join(" · "),
        ]),
      ),
    );
  $("forget").onclick = () => {
    baseline = null;
    renderHistory();
  };
}
load(demo(), true);
