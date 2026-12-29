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
const uniq = (xs) => [...new Set(xs)];
const cloud = (m) => (m.vault_id.startsWith("azure:") ? "Azure" : "AWS");
const region = (m) => m.vault_id.split(":")[2] || "Unknown";
const vault = (m) => m.vault_id.split(":").slice(3).join(":") || region(m);
const accounts = (f) => uniq(f.members.map((m) => m.account_id));
const vaults = (f) => uniq(f.members.map((m) => m.vault_id));
const category = (f) =>
  uniq(f.members.map(cloud)).length > 1
    ? "Cross-cloud"
    : {
        "cross-account": "Cross-account",
        "cross-region": "Cross-region",
        "cross-vault": "Cross-vault",
        "same-vault": "Same vault",
      }[f.classification] || "Other";
const status = (f) =>
  f.verified
    ? f.unverified
      ? "Partially verified"
      : "Verified"
    : "Unverified";
const priority = (f) =>
  accounts(f).length > 1 ? 1 : vaults(f).length > 1 ? 2 : 3;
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
let doc,
  groups,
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
  if (
    data?.meta?.tool !== "secretcompare" ||
    !Array.isArray(data.coverage) ||
    (!Array.isArray(data.findings) && data.findings != null) ||
    data.meta.findings !== (data.findings || []).length
  )
    throw Error(
      "Choose a full Secret Compare JSON report, including its findings.",
    );
  const rows = data.findings || [];
  const valid = (m) =>
    typeof m?.vault_id === "string" && typeof m.account_id === "string";
  if (
    !data.coverage.every(valid) ||
    !rows.every(
      (f) =>
        typeof f?.label === "string" &&
        Array.isArray(f.members) &&
        f.members.length >= 2 &&
        f.members.every((m) => valid(m) && typeof m.secret_name === "string"),
    )
  )
    throw Error("This report has invalid or missing locations.");
  doc = data;
  sample = example || data.meta.run_id === "sample";
  owners.clear();
  page = 0;
  groups = [...rows].sort(
    (a, b) =>
      accounts(b).length - accounts(a).length ||
      vaults(b).length - vaults(a).length ||
      b.members.length - a.members.length,
  );
  selected = groups[0];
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
        : doc.meta.finished
          ? new Date(doc.meta.finished).toLocaleString()
          : "Imported report",
    ) +
    "</span>";
  $("foot").textContent = sample
    ? "Synthetic data · No cloud requests"
    : "Sensitive report · Keep private";
  const gaps =
    doc.meta.incomplete ||
    doc.coverage.some(
      (c) =>
        c.status !== "ok" ||
        c.truncated ||
        c.skipped ||
        c.verification_failures ||
        c.region_fallback,
    );
  $("incomplete").hidden = !gaps;
  $("incomplete").innerHTML =
    'Coverage incomplete. Resolve missing reads before treating this as a full inventory. <button id="seeGaps">View coverage →</button>';
  $("seeGaps").onclick = () => switchTab("coverage");
  const members = groups.flatMap((f) => f.members);
  const n = uniq(members.map((m) => m.vault_id + "|" + m.secret_name)).length;
  const metrics = [
    [
      "Secrets scanned",
      doc.meta.secrets_scanned,
      plural(doc.coverage.length, "vault") + " in scope",
      "vault",
    ],
    [
      "Reused values",
      groups.length,
      plural(groups.filter((f) => accounts(f).length > 1).length, "group") +
        " across accounts",
      "links",
    ],
    ["Affected secrets", n, "Distinct secret locations", "key"],
    [
      "Accounts affected",
      uniq(members.map((m) => m.account_id)).length,
      "Of " + uniq(doc.coverage.map((c) => c.account_id)).length + " in scope",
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
        num(value) +
        '</div><div class="sub">' +
        sub +
        "</div></div>",
    )
    .join("");
  switchTab("overview");
}
function switchTab(next) {
  tab = next;
  document.querySelectorAll("[data-tab]").forEach((b) => {
    b.setAttribute("aria-current", b.dataset.tab === tab ? "page" : "false");
    $(b.dataset.tab).hidden = b.dataset.tab !== tab;
  });
  $("title").textContent = {
    overview: "Secret reuse overview",
    coverage: "Scan coverage",
    plan: "Remediation plan",
  }[tab];
  if (tab === "overview") renderGroups();
  else if (tab === "coverage") coverage();
  else renderPlan();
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
for (const id of ["matrix", "radius"]) {
  $(id).onclick = () => {
    const matrix = id === "matrix";
    $("analysis").classList.toggle("wide", matrix);
    $("matrix").setAttribute("aria-pressed", String(matrix));
    $("radius").setAttribute("aria-pressed", String(!matrix));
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
          return (
            '<td><span class="heat level' +
            Math.min(n, 3) +
            '">' +
            (n ? num(n) : "–") +
            "</span></td>"
          );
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
}
function renderGroups() {
  const q = $("query").value.trim().toLowerCase(),
    filter = $("filter").value;
  const items = groups.filter(
    (f) =>
      (!filter || category(f) === filter) &&
      (!q ||
        f.label.toLowerCase().includes(q) ||
        f.members.some((m) =>
          [m.secret_name, m.account_id, m.vault_id, m.field]
            .join(" ")
            .toLowerCase()
            .includes(q),
        )),
  );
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
for (const id of ["filter", "query"])
  $(id).oninput = () => {
    page = 0;
    renderGroups();
  };
function renderMap() {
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
      (groups.length
        ? "Clear your filters to see all matches."
        : "No reuse found in the scanned scope.") +
      "</div>";
    $("locations").innerHTML = "";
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
              '<div class="branch"><b>' +
              cloud(ms[0]) +
              " · " +
              esc(idShort(id)) +
              "</b><br>" +
              plural(ms.length, "secret") +
              " in " +
              plural(uniq(ms.map((m) => m.vault_id)).length, "vault") +
              "</div>"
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
          '<g transform="translate(390 ' +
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
        '<svg role="img" aria-label="Affected accounts for ' +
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
  $("locations").innerHTML = table(
    [
      "Secret name",
      "Cloud",
      "Account / subscription",
      "Region",
      "Vault",
      "Version",
    ],
    f.members.map((m) => [
      m.secret_name + (m.field ? " · " + m.field : ""),
      cloud(m),
      m.account_id,
      region(m),
      vault(m),
      m.version_stage,
    ]),
  );
}
function coverage() {
  $("coverageStatus").innerHTML = pill(
    $("incomplete").hidden ? "Complete" : "Incomplete",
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
    doc.coverage.map((c) => [
      cloud(c),
      c.account_id,
      vault(c),
      c.region,
      c.status,
      c.scanned,
      c.skipped,
      gapNotes(c),
    ]),
  );
  $("iam").hidden = !doc.read_only?.length;
  if (!$("iam").hidden)
    $("iam").innerHTML =
      '<div class="panelhead"><h2>AWS permission simulation</h2></div>' +
      table(
        ["Account", "Result", "Details"],
        doc.read_only.map((r) => [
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
  const gaps = doc.coverage.filter(
    (c) =>
      c.status !== "ok" ||
      c.truncated ||
      c.skipped ||
      c.verification_failures ||
      c.region_fallback,
  );
  const risks = (doc.read_only || []).filter(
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
        const o = owners.get(i) || {};
        const fields = edit
          ? '<div class="row"><label>Owner<input data-i="' +
            i +
            '" data-name="owner" value="' +
            esc(o.owner) +
            '" placeholder="Assign owner"></label><label>Due date<input type="date" data-i="' +
            i +
            '" data-name="due" value="' +
            esc(o.due) +
            '"></label></div>'
          : "<p>Owner: " +
            esc(o.owner || "Unassigned") +
            " · Due: " +
            esc(o.due || "To schedule") +
            "</p>";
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
    owners.set(i, { ...owners.get(i), [t.dataset.name]: t.value });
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
    num(doc.meta.secrets_scanned) +
    " secrets scanned · " +
    plural(doc.coverage.length, "vault") +
    " · " +
    plural(groups.length, "reuse group") +
    " · " +
    ($("incomplete").hidden ? "Complete" : "Incomplete") +
    " reported coverage</p>" +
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
$("save").onclick = () =>
  download(
    "secretcompare.report.json",
    JSON.stringify(doc, null, 2),
    "application/json",
  );
$("import").onclick = () => $("file").click();
$("file").onchange = async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  try {
    const data = JSON.parse(await file.text());
    load(data);
  } catch (err) {
    notice(
      err instanceof SyntaxError
        ? "Choose a valid Secret Compare JSON report."
        : err.message,
    );
  }
  e.target.value = "";
};
function updateForm() {
  $("awsSettings").hidden = !$("aws").checked;
  $("azSettings").hidden = !$("azure").checked;
  $("awsIDs").hidden = $("mode").value === "organization";
  $("regions").disabled = $("all").checked;
}
for (const id of ["mode", "aws", "azure", "all"]) $(id).onchange = updateForm;
$("new").onclick = () => {
  $("formError").hidden = true;
  updateForm();
  $("setup").showModal();
};
$("close").onclick = () => $("setup").close();
$("setup").oncancel = (e) => {
  if (progress) e.preventDefault();
};
$("cancel").onclick = () => progress?.abort();
const words = (value) => value.split(/[\s,]+/).filter(Boolean);
function settings() {
  const aws = $("aws").checked,
    azure = $("azure").checked;
  const config = { run: { max_secrets: Number($("cap").value) } };
  if (!aws && !azure) throw Error("Choose at least one cloud.");
  if (aws) {
    const mode = $("mode").value,
      role = $("role").value.trim();
    const ids = words($("accounts").value);
    if (mode === "explicit" && !ids.length)
      throw Error("Enter at least one AWS account ID.");
    if (
      (mode === "organization" || ids.length > 1) &&
      !role.includes("{{account_id}}")
    )
      throw Error(
        "Use a role template containing {{account_id}} for multiple accounts or Organizations.",
      );
    if (!$("all").checked && !words($("regions").value).length)
      throw Error("Specify at least one region.");
    config.run.regions = words($("regions").value);
    config.discovery = {
      mode,
      role_arn_template: role,
      external_id: $("external").value,
    };
    config.identity = { profile: $("profile").value.trim() };
    if (mode === "explicit")
      config.accounts = ids.map((account_id) => ({ account_id }));
  }
  if (azure) {
    config.azure = $("subs")
      .value.split(/\n/)
      .filter((l) => l.trim())
      .map((line) => {
        const [id, vaults = "", ...extra] = line.split(":");
        if (extra.length || (line.includes(":") && !words(vaults).length))
          throw Error(
            "Enter vault names after the colon or omit the colon for all vaults.",
          );
        return { subscription_id: id.trim(), vaults: words(vaults) };
      });
    if (!config.azure.length) throw Error("Enter an Azure subscription UUID.");
  }
  return {
    config,
    allRegions: aws && $("all").checked,
    normalize: $("normalize").checked,
    jsonFields: $("fields").checked,
    verify: $("verify").checked,
    assertReadOnly: aws && $("readonly").checked,
    minLength: Number($("min").value),
  };
}
async function submit(save) {
  $("formError").hidden = true;
  try {
    const body = JSON.stringify(settings());
    if (!key)
      throw Error("Open the private link printed on startup to run a scan.");
    progress = new AbortController();
    for (const id of ["yaml", "start", "close"]) $(id).disabled = true;
    $("cancel").hidden = false;
    $("start").textContent = save ? "Preparing…" : "Scanning…";
    const response = await fetch(save ? "/api/config" : "/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Session": key },
      body,
      signal: progress.signal,
    });
    const text = await response.text();
    if (!response.ok) throw Error(text);
    if (save) download("vaults.local.yaml", text, "text/yaml");
    else {
      load(JSON.parse(text));
      $("setup").close();
      window.scrollTo(0, 0);
    }
  } catch (err) {
    $("formError").textContent =
      err.name === "AbortError"
        ? "Cancelled. The previous report is unchanged."
        : err.message;
    $("formError").hidden = false;
    $("formError").scrollIntoView({ block: "nearest" });
  } finally {
    progress = null;
    for (const id of ["yaml", "start", "close"]) $(id).disabled = false;
    $("cancel").hidden = true;
    $("start").textContent = "Run scan";
  }
}
$("scope").onsubmit = (e) => {
  e.preventDefault();
  submit(false);
};
$("yaml").onclick = () => {
  if ($("scope").reportValidity()) submit(true);
};
window.matchMedia("(max-width:569px)").addEventListener("change", renderMap);
load(demo(), true);
