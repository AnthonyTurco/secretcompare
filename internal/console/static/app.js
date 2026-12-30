"use strict";
const $ = (id) => document.getElementById(id);
function icon(name) {
  return (
    '<svg aria-hidden="true" width="19" height="19" fill="currentColor"><use href="/icons.svg#' +
    name +
    '"/></svg>'
  );
}
document
  .querySelectorAll("[data-icon]")
  .forEach((b) => b.insertAdjacentHTML("afterbegin", icon(b.dataset.icon)));
const key = location.hash.slice(1) || sessionStorage.getItem("session");
if (key) {
  sessionStorage.setItem("session", key);
  history.replaceState(null, "", location.pathname);
}
const esc = (x) =>
  String(x ?? "").replace(
    /[&<>"']/g,
    (ch) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        ch
      ],
  );
const num = (x) => Number(x || 0).toLocaleString("en-US");
const plural = (n, s) => num(n) + " " + s + (n === 1 ? "" : "s");
const idShort = (id) =>
  id.length > 16 ? id.slice(0, 8) + "…" + id.slice(-5) : id;
const pill = (label, cl = "") =>
  '<span class="pill ' + cl + '">' + esc(label) + "</span>";
function demo() {
  const a = "184205731609",
    b = "620387451290",
    c = "390158642773",
    d = "ec3a5730-1669-43d9-8546-69784adc9672",
    e = "5f4d0bac-94a6-4238-8622-b226394e1086";
  const coverage = [
    [a, "us-east-1"],
    [a, "us-west-2"],
    [b, "eu-west-1"],
    [c, "us-east-1"],
    [d, "eastus", "prod-core"],
    [e, "westeurope", "ops-vault"],
    [d, "eastus", "data-services"],
    [b, "us-east-1"],
  ].map(([account_id, region, n], i) => ({
    account_id,
    region,
    vault_id: n
      ? "azure:" + account_id + ":" + region + ":" + n
      : "aws:" + account_id + ":" + region,
    status: "ok",
    scanned: [326, 160, 241, 110, 188, 212, 175, 170][i],
    skipped: 0,
  }));
  const list = [
    [
      "cross-account",
      [0, 0, 1, 2, 4, 5, 6],
      [
        "prod/payments/db",
        "prod/reporting/db",
        "dr/warehouse/db",
        "staging/payments/db",
        "billing-db",
        "finance-read",
        "reporting-db",
      ],
    ],
    [
      "cross-account",
      [0, 2, 3, 7],
      ["prod/webhook", "uat/integrations", "sandbox/events", "test/webhook"],
    ],
    [
      "cross-account",
      [1, 4, 6],
      ["prod/analytics/token", "analytics-token", "warehouse-key"],
    ],
    [
      "cross-region",
      [0, 1, 1],
      ["prod/core/cache", "dr/cache", "dr/session-store"],
    ],
    ["cross-vault", [4, 6], ["deploy-token", "pipeline-token"]],
    ["same-vault", [3, 3], ["dev/crm", "dev/mail"]],
    ["same-vault", [5, 5], ["export-signing", "archive-signing"]],
  ];
  const findings = list.map(([classification, ids, names], i) => ({
    classification,
    label: "H" + (i + 1),
    verified: i !== 4,
    members: ids.map((j, k) => ({
      account_id: coverage[j].account_id,
      vault_id: coverage[j].vault_id,
      secret_name: names[k],
      last_changed: new Date(
        Date.now() - 86400000 * (31 + i * 48 + k * 23),
      ).toISOString(),
      version_stage: j >= 4 && j <= 6 ? "latest" : "AWSCURRENT",
    })),
  }));
  return {
    meta: {
      tool: "secretcompare",
      run_id: "sample",
      secrets_scanned: coverage.reduce((s, c) => s + c.scanned, 0),
      incomplete: false,
      findings: findings.length,
    },
    coverage,
    findings,
  };
}
let detailFocus = null,
  visibleLocations = [];
let doc,
  groups,
  allGroups,
  scoped,
  selected,
  tab = "overview",
  page = 0,
  sample = false,
  owners = new Map(),
  progress;
function notice(s) {
  $("notice").textContent = s;
  $("notice").hidden = !s;
}
function load(data, example = false) {
  if (data?.meta?.only)
    throw Error(
      "Filtered report. Run the CLI without --only and import the full JSON report.",
    );
  if (
    data?.meta?.tool !== "secretcompare" ||
    !Array.isArray(data.coverage) ||
    !data.coverage.length ||
    (data.meta.vaults != null && data.meta.vaults !== data.coverage.length) ||
    !Number.isSafeInteger(data.meta.secrets_scanned) ||
    data.meta.secrets_scanned < 0 ||
    (data.read_only != null &&
      (!Array.isArray(data.read_only) ||
        !data.read_only.every(
          (r) =>
            typeof r?.account_id === "string" &&
            (r.allowed == null || Array.isArray(r.allowed)),
        ))) ||
    (!Array.isArray(data.findings) && data.findings != null) ||
    data.meta.findings !== (data.findings || []).length
  )
    throw Error(
      "Choose a full Secret Compare JSON report, including its findings.",
    );
  const rows = data.findings || [];
  const covered = new Map(
    data.coverage.map((c) => [c?.vault_id, c?.account_id]),
  );
  const valid = (m) =>
    typeof m?.vault_id === "string" && typeof m.account_id === "string";
  if (
    !data.coverage.every((c) => valid(c) && typeof c.status === "string") ||
    !rows.every(
      (f) =>
        typeof f?.label === "string" &&
        Array.isArray(f.members) &&
        f.members.length >= 2 &&
        f.members.every(
          (m) =>
            valid(m) &&
            covered.get(m.vault_id) === m.account_id &&
            typeof m.secret_name === "string",
        ),
    )
  )
    throw Error("This report has invalid or missing locations.");
  doc = data;
  sample = example || data.meta.run_id === "sample";
  owners.clear();
  page = 0;
  allGroups = [...rows].sort(
    (a, b) =>
      accounts(b).length - accounts(a).length ||
      vaults(b).length - vaults(a).length ||
      b.members.length - a.members.length,
  );
  allGroups.forEach((f) => {
    if (Object.hasOwn(data.remediation || {}, f.label))
      owners.set(f.label, data.remediation[f.label]);
  });
  selected = allGroups[0];
  resetReporting();
  $("exposure").replaceChildren();
  $("groups").replaceChildren();
  $("diagram").replaceChildren();
  $("query").value = "";
  $("filter").value = "";
  notice("");
  $("source").innerHTML =
    (sample
      ? pill("Example data", "sample")
      : pill("Run " + doc.meta.run_id, "cool")) +
    "<span>" +
    esc(
      sample
        ? "AWS Secrets Manager / Azure Key Vault"
        : doc.meta.finished && !doc.meta.finished.startsWith("0001-")
          ? new Date(doc.meta.finished).toLocaleString()
          : "Imported report",
    ) +
    "</span>";
  $("foot").textContent = sample
    ? "Synthetic data · No cloud requests"
    : "Sensitive report · Keep private";
  const gaps =
    doc.meta.incomplete ||
    doc.meta.secrets_skipped > 0 ||
    allGroups.some((f) => f.unverified > 0) ||
    doc.coverage.some(
      (c) =>
        c.status !== "ok" ||
        c.truncated ||
        c.capped ||
        c.skipped ||
        c.verification_failures ||
        c.region_fallback,
    );
  $("incomplete").hidden = !gaps;
  $("incomplete").innerHTML =
    (doc.meta.filtered
      ? "Imported subset. Reload the original for full coverage. "
      : doc.meta.coverage_unknown
        ? "CSV without coverage. Totals are unknown. Only affected vaults are shown. "
        : "Coverage incomplete. Resolve missing reads before treating this as a full inventory. ") +
    '<button id="seeGaps">View coverage →</button>';
  $("seeGaps").onclick = () => {
    clearFilters();
    switchTab("coverage");
  };
  refreshView("overview");
}
function renderMetrics() {
  const members = groups.flatMap((f) => f.members);
  const n = uniq(members.map(Reporting.locationKey)).length;
  const metrics = [
    [
      "Secrets scanned",
      scoped.meta.coverage_unknown ? null : scoped.meta.secrets_scanned,
      plural(scoped.coverage.length, "vault") + " in scope",
      "vault",
    ],
    [
      "Reused values",
      groups.length,
      plural(groups.filter((f) => priority(f) === 1).length, "group") +
        (isFiltered() ? " originally across accounts" : " across accounts"),
      "links",
    ],
    ["Affected secrets", n, "Distinct secret locations", "key"],
    [
      "Accounts affected",
      uniq(members.map((m) => m.account_id)).length,
      "Of " +
        uniq(scoped.coverage.map((c) => c.account_id)).length +
        " in scope",
      "graph",
    ],
  ];
  $("stats").innerHTML = metrics
    .map(
      ([label, value, sub, ic]) =>
        '<div class="metric"><div class="metricTop">' +
        label +
        icon(ic) +
        '</div><div class="number">' +
        (value === null ? "Unknown" : num(value)) +
        '</div><div class="sub">' +
        sub +
        "</div></div>",
    )
    .join("");
}
function switchTab(next) {
  if (tab === "advisor" && next !== tab) Advisor.clear();
  tab = next;
  $("saveFiltered").disabled = next === "history" && !baseline;
  document.querySelectorAll("[data-tab]").forEach((b) => {
    b.setAttribute("aria-current", b.dataset.tab === tab ? "page" : "false");
    $(b.dataset.tab).hidden = b.dataset.tab !== tab;
  });
  $("title").textContent = {
    overview: "Secret reuse overview",
    coverage: "Scan coverage",
    plan: "Remediation plan",
    reports: "Reports",
    history: "Compare scans",
    advisor: "AI security advisor",
  }[tab];
  if (tab === "overview") renderGroups();
  else if (tab === "coverage") coverage();
  else if (tab === "plan") renderPlan();
  else if (tab === "reports") renderReports();
  else if (tab === "advisor") Advisor.render();
  else renderHistory();
}
document
  .querySelectorAll("[data-tab]")
  .forEach((b) => (b.onclick = () => switchTab(b.dataset.tab)));
function table(head, rows) {
  return (
    '<div class="tablewrap"><table><thead><tr>' +
    head.map((h) => "<th>" + esc(h) + "</th>").join("") +
    "</tr></thead><tbody>" +
    rows
      .map(
        (row) =>
          "<tr>" + row.map((c) => "<td>" + esc(c) + "</td>").join("") + "</tr>",
      )
      .join("") +
    "</tbody></table></div>"
  );
}
const pageSize = 7;
$("configure").onclick = () => $("new").click();
$("remediate").onclick = () => switchTab("plan");
const displays = ["matrix", "radius", "network"];
for (const id of displays) {
  $(id).onclick = () => {
    detailFocus = null;
    const matrix = id === "matrix";
    $("analysis").classList.toggle("wide", matrix);
    for (const mode of displays)
      $(mode).setAttribute("aria-pressed", String(mode === id));
    $("analysis").hidden = id === "network";
    $("networkPanel").hidden = id !== "network";
    if (id !== "network" && groups.includes(selected))
      page = Math.floor(groups.indexOf(selected) / pageSize);

    $("groupTitle").textContent = matrix ? "Account exposure" : "Reuse groups";
    $("exposure").hidden = !matrix;
    $("groups").hidden = matrix;
    document.querySelector(".map").hidden = matrix;
    renderGroups();
  };
}

// Only render columns affected by this page of groups. Include full IDs for disambiguation.
function renderMatrix(visible) {
  const columns = new Map();
  const counts = visible.map((f) => {
    const row = new Map();
    for (const m of f.members) {
      columns.set(m.account_id, cloud(m));
      row.set(m.account_id, (row.get(m.account_id) || 0) + 1);
    }
    return row;
  });
  const ids = [...columns.keys()].sort(
    (a, b) =>
      columns.get(a).localeCompare(columns.get(b)) || a.localeCompare(b),
  );
  const head = ids
    .map(
      (id) =>
        '<th scope="col" title="' +
        esc(id) +
        '">' +
        columns.get(id) +
        "<small>" +
        esc(idShort(id)) +
        "</small></th>",
    )
    .join("");
  const rows = visible
    .map((f, i) => {
      const cells = ids
        .map((id) => {
          const n = counts[i].get(id) || 0;
          return n
            ? '<td><button class="heat level' +
                Math.min(n, 3) +
                '" data-row="' +
                i +
                '" data-account="' +
                esc(id) +
                '" aria-label="' +
                esc(f.label + " · " + id + " · " + plural(n, "secret")) +
                '">' +
                num(n) +
                "</button></td>"
            : '<td><span class="heat">–</span></td>';
        })
        .join("");
      return (
        '<tr><th scope="row"><button class="pick" aria-pressed="' +
        (selected === f) +
        '">' +
        esc(f.label) +
        "</button></th><td>" +
        category(f) +
        "</td>" +
        cells +
        "<td>" +
        num(f.members.length) +
        "</td></tr>"
      );
    })
    .join("");
  $("exposure").innerHTML = visible.length
    ? '<div class="matrixKey">Matches per account or subscription <span class="level1">1</span><span class="level2">2</span><span class="level3">3+</span></div><div class="tablewrap"><table aria-label="Matches per account or subscription"><thead><tr><th>Group</th><th>Scope</th>' +
      head +
      "<th>Total</th></tr></thead><tbody>" +
      rows +
      "</tbody></table></div>"
    : '<div class="empty">No matching groups</div>';
  for (const button of $("exposure").querySelectorAll("[data-row]"))
    button.onclick = () => {
      selected = visible[button.dataset.row];
      renderGroups();
      showLocations(selected, button.dataset.account);
    };
}
function renderGroups() {
  visibleLocations = [];
  if (detailFocus === "account") detailFocus = null;
  if (!$("networkPanel").hidden) {
    renderNetwork();
    return;
  }
  const items = groups;
  const visible = items.slice(page * pageSize, (page + 1) * pageSize);
  if (!visible.includes(selected)) selected = visible[0];
  $("count").textContent = num(items.length) + " total";
  if (!$("exposure").hidden) renderMatrix(visible);
  else
    $("groups").innerHTML =
      visible
        .map(
          (f) =>
            '<button class="group" aria-pressed="' +
            (f === selected) +
            '"><span class="hid">' +
            esc(f.label) +
            '</span><span class="name">' +
            esc(category(f)) +
            '<span class="sub">' +
            plural(accounts(f).length, "account") +
            " · " +
            plural(vaults(f).length, "vault") +
            '</span></span><span class="qty">' +
            num(f.members.length) +
            "</span>" +
            icon("arrow") +
            "</button>",
        )
        .join("") || '<div class="empty">No matching groups</div>';
  const buttons = document.querySelectorAll(
    $("exposure").hidden ? ".group" : ".pick",
  );
  buttons.forEach(
    (b, i) =>
      (b.onclick = () => {
        selected = visible[i];
        detailFocus = "group";
        buttons.forEach((button) =>
          button.setAttribute("aria-pressed", String(button === b)),
        );
        renderMap();
      }),
  );
  $("paging").hidden = items.length <= pageSize;
  $("paging").innerHTML =
    '<button id="prev" ' +
    (page ? "" : "disabled") +
    ">←</button><span>Page " +
    (page + 1) +
    " of " +
    Math.max(1, Math.ceil(items.length / pageSize)) +
    '</span><button id="next" ' +
    (items.length > (page + 1) * pageSize ? "" : "disabled") +
    ">→</button>";
  $("prev").onclick = () => {
    page--;
    renderGroups();
  };
  $("next").onclick = () => {
    page++;
    renderGroups();
  };
  renderMap();
}
function renderMap() {
  if (!$("networkPanel").hidden) return;
  const f = selected;
  $("remediate").hidden = !f;
  $("legend").innerHTML =
    '<span><i class="dot" style="color:#0f62fe"></i>AWS account</span><span><i class="dot" style="color:#6929c4"></i>Azure subscription</span><span>Line width shows secret count</span>';
  $("locationTitle").textContent = f
    ? "Affected secrets · " + f.label
    : "Affected secrets";
  $("verified").innerHTML = f
    ? pill(status(f), f.verified && !f.unverified ? "" : "warn")
    : "";
  if (!f) {
    $("summary").textContent = "";
    $("diagram").innerHTML =
      '<div class="empty">' +
      (allGroups.length
        ? "Clear your filters to see all matches."
        : !$("incomplete").hidden
          ? "No matches reported. Coverage is incomplete."
          : "No reuse found in the scanned scope.") +
      "</div>";
    $("locations").innerHTML = "";
    $("save").hidden = true;
    visibleLocations = [];
    return;
  }
  const ids = accounts(f);
  $("summary").innerHTML =
    "<b>" +
    esc(f.label) +
    "</b> &nbsp; / &nbsp; " +
    plural(f.members.length, "secret") +
    " in " +
    plural(vaults(f).length, "vault") +
    " across " +
    plural(ids.length, "account");
  const byID = new Map(ids.map((id) => [id, []]));
  for (const m of f.members) byID.get(m.account_id).push(m);
  if ($("exposure").hidden) {
    const compact = window.innerWidth < 570;
    const h = Math.max(290, ids.length * 72 + 20),
      y = h / 2;
    if (compact) {
      $("legend").lastElementChild.remove();
      $("diagram").innerHTML =
        '<div class="mobileMap"><strong>' +
        esc(f.label) +
        " · " +
        plural(f.members.length, "secret") +
        "</strong>" +
        ids
          .map((id) => {
            const ms = byID.get(id);
            return (
              '<button class="branch" data-account="' +
              esc(id) +
              '"><b>' +
              cloud(ms[0]) +
              " · " +
              esc(idShort(id)) +
              "</b><br>" +
              plural(ms.length, "secret") +
              " in " +
              plural(uniq(ms.map((m) => m.vault_id)).length, "vault") +
              "</button>"
            );
          })
          .join("") +
        "</div>";
    } else {
      let paths = "",
        nodes = "";
      ids.forEach((id, i) => {
        const ms = byID.get(id),
          aws = cloud(ms[0]) === "AWS",
          c = aws ? "#0f62fe" : "#6929c4",
          cy = ((i + 0.5) * (h - 20)) / ids.length + 10;
        paths +=
          '<path d="M190 ' +
          y +
          " C 288 " +
          y +
          ",280 " +
          cy +
          ",391 " +
          cy +
          '" fill="none" stroke="' +
          c +
          '" stroke-opacity=".58" stroke-width="' +
          Math.min(16, 2 + ms.length * 2.3) +
          '" stroke-linecap="round"/>';
        nodes +=
          '<g role="button" tabindex="0" data-account="' +
          esc(id) +
          '" transform="translate(390 ' +
          (cy - 28) +
          ')"><title>' +
          esc(id) +
          '</title><rect width="271" height="56" fill="white" stroke="#d4dfe3"/><circle cy="28" r="5" fill="' +
          c +
          '"/><rect x="13" y="11" width="45" height="34" fill="' +
          (aws ? "#edf5ff" : "#f6f2ff") +
          '"/><text x="35.5" y="32" text-anchor="middle" font-size="12" font-weight="650" fill="' +
          (aws ? "#0043ce" : "#6929c4") +
          '">' +
          cloud(ms[0]) +
          '</text><text x="69" y="23" fill="#17353d" font-weight="600">' +
          esc(idShort(id)) +
          '</text><text x="69" y="41" fill="#627982" font-size="12">' +
          plural(uniq(ms.map((m) => m.vault_id)).length, "vault") +
          " · " +
          plural(uniq(ms.map(region)).length, "region") +
          '</text><text text-anchor="end" x="253" y="34" font-weight="650" font-size="18" fill="#17353d">' +
          ms.length +
          "</text></g>";
      });
      $("diagram").innerHTML =
        '<svg role="group" aria-label="Affected accounts for ' +
        esc(f.label) +
        '" viewBox="0 0 690 ' +
        h +
        '">' +
        paths +
        '<g transform="translate(32 ' +
        (y - 51) +
        ')"><rect width="161" height="102" fill="#0d365f"/><circle cx="161" cy="51" r="6" fill="#78a9ff" stroke="#0d365f" stroke-width="2"/><text x="19" y="26" fill="#d0e2ff" font-size="10" font-weight="600" letter-spacing="1.4">SHARED VALUE</text><text x="19" y="58" fill="white" font-weight="600" font-size="' +
        (f.label.length > 6 ? 15 : 26) +
        '">' +
        esc(f.label) +
        '</text><text x="19" y="81" fill="#edf5ff">' +
        plural(f.members.length, "secret") +
        "</text></g>" +
        nodes +
        "</svg>";
    }
  }
  for (const el of $("diagram").querySelectorAll("[data-account]")) {
    el.onclick = () => showLocations(f, el.dataset.account);
    if (el.localName === "g")
      el.onkeydown = (e) => {
        if (["Enter", " "].includes(e.key)) {
          e.preventDefault();
          el.onclick();
        }
      };
  }
  showLocations(f);
}

function showLocations(f, id, networkIDs) {
  if (id) detailFocus = "account";
  const ids = id ? [id] : networkIDs;
  const members = ids
    ? f.members.filter((m) => ids.includes(m.account_id))
    : f.members;
  $("save").hidden = false;
  visibleLocations = members;
  $("locationTitle").textContent =
    "Affected secrets · " +
    f.label +
    (members.length !== originalGroup(f).members.length
      ? " · " + members.length + " of " + originalGroup(f).members.length
      : "");
  $("save").textContent =
    id || isFiltered() || detailFocus ? "Save shown rows" : "Save report";
  $("locations").innerHTML =
    (id
      ? '<button class="link" id="allLocations">Show group locations</button>'
      : "") +
    table(
      [
        "Secret name",
        "Cloud",
        "Account / subscription",
        "Region",
        "Vault",
        "Version",
        "Environment (inferred)",
        "Last changed",
      ],
      members.map((m) => [
        m.secret_name + (m.field ? " · " + m.field : ""),
        cloud(m),
        m.account_id,
        region(m),
        vault(m),
        m.version_stage,
        Reporting.environment(m),
        m.last_changed?.slice(0, 10) || "Unknown",
      ]),
    );
  if (id) {
    $("allLocations").onclick = () => {
      detailFocus = "group";
      showLocations(f);
    };
    $("allLocations").focus();
  }
}
function coverage() {
  $("coverageStatus").innerHTML = pill(
    scoped.meta.filtered
      ? "Filtered"
      : $("incomplete").hidden
        ? "Complete"
        : "Incomplete",
    $("incomplete").hidden ? "" : "warn",
  );
  $("vaults").innerHTML = table(
    [
      "Cloud",
      "Account / subscription",
      "Vault",
      "Region",
      "Status",
      "Scanned",
      "Skipped",
      "Notes",
    ],
    scoped.coverage.map((c) => [
      cloud(c),
      c.account_id,
      vault(c),
      c.region,
      c.status,
      c.status === "unknown" ? "Unknown" : c.scanned,
      c.skipped,
      gapNotes(c),
    ]),
  );
  $("iam").hidden = !scoped.read_only?.length;
  if (!$("iam").hidden)
    $("iam").innerHTML =
      '<div class="panelhead"><h2>AWS permission simulation</h2></div>' +
      table(
        ["Account", "Result", "Details"],
        scoped.read_only.map((r) => [
          r.account_id,
          r.allowed?.length ? "Fail" : r.checked ? "Pass" : "Unverified",
          r.allowed?.join(", ") || r.note || "Simulated actions denied",
        ]),
      );
}
function gapNotes(c) {
  return [
    c.reason,
    c.note,
    c.truncated ? "Truncated" : "",
    c.region_fallback ? "Region fallback" : "",
    c.verification_failures ? "Failed checks: " + c.verification_failures : "",
    ...Object.entries(c.skip_reasons || {}).map(([k, v]) => k + " × " + v),
  ]
    .filter(Boolean)
    .join(" · ");
}

function planHTML(edit) {
  const gaps = scoped.coverage.filter(
    (c) =>
      c.status !== "ok" ||
      c.truncated ||
      c.capped ||
      c.skipped ||
      c.verification_failures ||
      c.region_fallback,
  );
  const risks = (scoped.read_only || []).filter(
    (r) => !r.checked || r.allowed?.length,
  );
  const pre =
    '<p class="intro">Prioritize shared credentials across accounts (P1), then across vaults (P2), then within a single vault (P3). This ranking reflects observed locations. Confirm actual consumers, privileges and replication before rotating.</p>' +
    (!$("incomplete").hidden
      ? '<div class="callout"><b>Incomplete coverage</b> · Resolve access, limits and verification gaps, then rerun the scan.<ul>' +
        gaps
          .map(
            (c) =>
              "<li>" +
              esc(c.vault_id) +
              " · " +
              esc(gapNotes(c) || c.status) +
              "</li>",
          )
          .join("") +
        "</ul></div>"
      : "") +
    (risks.length
      ? '<div class="callout">Review AWS permissions before rescanning.<ul>' +
        risks
          .map(
            (r) =>
              "<li>" +
              esc(r.account_id) +
              " · " +
              esc(r.allowed?.join(", ") || r.note || "Unverified") +
              "</li>",
          )
          .join("") +
        "</ul></div>"
      : "") +
    "<h3>Rotation procedure</h3><ol><li>Confirm the affected secret versions and identify each consuming application and owner. Document intentional replicas.</li><li>Issue independent, least-privilege credentials for unrelated consumers. Stage replacements in each listed vault and prepare rollback.</li><li>Move consumers to the new credentials and check health and authentication logs before revoking the shared credential.</li><li>Rerun the same scope with verification enabled. Close only after complete coverage and no unexplained matches. Document approved exceptions and review dates.</li></ol>";
  return (
    pre +
    (groups
      .map((f, i) => {
        const o = owners.get(f.label) || {};
        const statuses = [
          "Open",
          "In progress",
          "Blocked",
          "Resolved",
          "Accepted risk",
        ];
        const fields = edit
          ? `<div class="row">
              <label>Owner<input data-i="${i}" data-name="owner" value="${esc(o.owner)}" placeholder="Assign owner"></label>
              <label>Due date<input type="date" data-i="${i}" data-name="due" value="${esc(o.due)}"></label>
              <label>Status<select data-i="${i}" data-name="status">${statuses.map((s) => "<option" + (s === o.status ? " selected" : "") + ">" + s + "</option>").join("")}</select></label>
            </div><label>Comments<textarea rows="2" data-i="${i}" data-name="comments" placeholder="Add a note without secret values">${esc(o.comments)}</textarea></label>`
          : `<p>Owner: ${esc(o.owner || "Unassigned")} · Due: ${esc(o.due || "To schedule")} · Status: ${esc(o.status || "Open")}</p><p>${esc(o.comments)}</p>`;
        return (
          '<div class="work"><h3><span class="tag ' +
          (priority(f) === 1 ? "hot" : "cool") +
          '">P' +
          priority(f) +
          "</span> &nbsp;" +
          esc(f.label) +
          " · " +
          category(f) +
          " · " +
          status(f) +
          "</h3><p>" +
          (!f.verified || f.unverified
            ? "Verify current values and resolve failed checks first. "
            : "") +
          plural(f.members.length, "secret") +
          " across " +
          plural(accounts(f).length, "account") +
          " and " +
          plural(vaults(f).length, "vault") +
          ". " +
          (priority(f) === 1
            ? "Separate credentials at each account boundary."
            : priority(f) === 2
              ? "Check disaster recovery and replication requirements."
              : "Consolidate intentional aliases or issue distinct credentials.") +
          "</p><ul>" +
          f.members
            .map(
              (m) =>
                "<li>" +
                esc(m.vault_id) +
                " · <b>" +
                esc(m.secret_name) +
                "</b>" +
                esc(m.field ? " · " + m.field : "") +
                " · " +
                esc(m.version_stage) +
                "</li>",
            )
            .join("") +
          "</ul>" +
          fields +
          "</div>"
        );
      })
      .join("") ||
      '<div class="empty">No reuse groups in the reported scope.</div>')
  );
}
function renderPlan() {
  $("planbody").innerHTML = planHTML(true);
  $("planbody").oninput = (e) => {
    const t = e.target,
      i = Number(t.dataset.i);
    owners.set(groups[i].label, {
      ...owners.get(groups[i].label),
      [t.dataset.name]: t.value,
    });
    if (t.dataset.name === "owner" && !$("facets").hidden) renderFilters();
    if (["owner", "status", "due"].includes(t.dataset.name)) scheduleUpdate(t);
  };
}
function download(name, text, type) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], { type }));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 5000);
}
function planDoc() {
  return (
    '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>Secret Compare · Remediation plan</title><style>body{max-width:840px;margin:32px auto;padding:0 24px;font:15px/1.55 system-ui;color:#161616}h1,h3{color:#0043ce}small{letter-spacing:1px}.callout{background:#fff4df;padding:14px}.work{padding:15px 0;border-top:1px solid #ccd9de;break-inside:avoid}li{overflow-wrap:anywhere}.tag{background:#edf2f2;padding:4px 8px}.hot{color:#a63f21}footer{margin:20px 0;font-size:12px}@media print{body{font-size:10pt;margin:0}}</style><body><small>SECRET COMPARE &nbsp; / &nbsp; SENSITIVE ' +
    (sample ? " / EXAMPLE DATA" : "") +
    "</small><h1>Secret reuse remediation plan</h1><p>Run " +
    esc(doc.meta.run_id) +
    " · Generated " +
    esc(new Date().toISOString()) +
    "</p><p>" +
    (scoped.meta.coverage_unknown
      ? "Unknown"
      : num(scoped.meta.secrets_scanned)) +
    " secrets scanned · " +
    plural(scoped.coverage.length, "vault") +
    " · " +
    plural(groups.length, "reuse group") +
    " · " +
    (scoped.meta.filtered
      ? "Filtered"
      : $("incomplete").hidden
        ? "Complete"
        : "Incomplete") +
    " reported coverage</p>" +
    "<p>" +
    esc(viewCaption()) +
    "</p>" +
    planHTML(false) +
    "<footer>Scope is limited to the findings in this report. Secret Compare does not change credentials.</footer></body></html>"
  );
}
$("export").onclick = () =>
  download(
    "secretcompare-" + (sample ? "sample-" : "") + "remediation.html",
    planDoc(),
    "text/html",
  );
$("print").onclick = () => window.print();
window.matchMedia("(max-width:569px)").addEventListener("change", renderMap);

window.addEventListener("beforeprint", () => {
  if (tab === "plan") $("planbody").innerHTML = reportHead() + planHTML(false);
});
window.addEventListener("afterprint", () => {
  if (tab === "plan") renderPlan();
});

$("aboutButton").onclick = async () => {
  const info = $("buildInfo");
  info.textContent = "Loading build details…";
  $("aboutDialog").showModal();
  try {
    const response = await fetch("/api/about", {
      method: "POST",
      headers: { "X-Session": key },
    });
    if (!response.ok) throw Error();
    const { version, commit, modified } = await response.json();
    info.textContent =
      "Version " +
      version +
      " · " +
      (commit ? "Commit " + commit.slice(0, 12) : "Commit unavailable") +
      (modified ? " · Modified build" : "");
    info.title = commit;
  } catch {
    info.textContent =
      "Build details unavailable. Open the original console link to retry.";
  }
};
$("closeAbout").onclick = () => $("aboutDialog").close();
